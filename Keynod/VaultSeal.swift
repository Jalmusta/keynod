import CryptoKit
import Darwin
import Foundation

/// `vault.json` with a seal, so metadata changed outside the app is noticed.
///
/// The titles and labels an approval names come from `vault.json`, while the
/// value it releases is the Keychain item keyed by the field id. A process of
/// the same user could edit the file (for example relabel the id of a valuable
/// field as a harmless one) and make the app load it. The seal is an
/// HMAC-SHA256, under a key only the app holds (`VaultSealKey`), over the whole
/// secrets list: secret ids, titles, field ids and labels together. A file
/// whose seal doesn't check, or that has none, is loaded but not trusted: the
/// command line releases nothing until the user confirms the vault in the app.
///
/// File shape, still plain JSON: `{"secrets":<list>,"seal":"<64 hex>"}`. The
/// seal covers exactly the bytes of `<list>`. A bare list (older builds, or a
/// vault the user hasn't confirmed) carries no seal.
enum VaultSeal {
    private static let head = Data(#"{"secrets":"#.utf8)
    private static let middle = Data(#","seal":""#.utf8)
    private static let tail = Data("\"}\n".utf8)
    private static let label = Data("keynod.vault.v1|".utf8)
    private static let hexCount = 64

    /// The file for `list` (the encoded secrets), sealed with `key`.
    static func seal(_ list: Data, key: SymmetricKey) -> Data {
        head + list + middle + Data(hex(mac(list, key)).utf8) + tail
    }

    /// The secrets list inside `file`, and whether it carries a seal that
    /// checks under `key` (false without a key, for a bare list, or for any
    /// file not exactly in the sealed shape).
    static func open(_ file: Data, key: SymmetricKey?) -> (list: Data, sealed: Bool) {
        let bytes = [UInt8](file)
        let h = [UInt8](head), m = [UInt8](middle), t = [UInt8](tail)
        guard bytes.count >= h.count + m.count + hexCount + t.count,
              Array(bytes.prefix(h.count)) == h, Array(bytes.suffix(t.count)) == t else { return (file, false) }
        let hexEnd = bytes.count - t.count
        let hexStart = hexEnd - hexCount
        let middleStart = hexStart - m.count
        guard middleStart >= h.count, Array(bytes[middleStart..<hexStart]) == m,
              let stored = unhex(String(decoding: bytes[hexStart..<hexEnd], as: UTF8.self)) else { return (file, false) }
        let list = Data(bytes[h.count..<middleStart])
        guard let key else { return (list, false) }
        return (list, HMAC<SHA256>.isValidAuthenticationCode(stored, authenticating: label + list, using: key))
    }

    /// Whether a loaded vault may be used for releases: a valid seal, or nothing in it to misname.
    static func trusted(sealed: Bool, secretCount: Int) -> Bool { sealed || secretCount == 0 }

    private static func mac(_ list: Data, _ key: SymmetricKey) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: label + list, using: key))
    }

    private static func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

    private static func unhex(_ text: String) -> Data? {
        guard text.count == hexCount else { return nil }
        var out = Data()
        var chars = Array(text.utf8)[...]
        while !chars.isEmpty {
            guard let byte = UInt8(String(decoding: chars.prefix(2), as: UTF8.self), radix: 16) else { return nil }
            out.append(byte)
            chars = chars.dropFirst(2)
        }
        return out
    }
}

extension VaultSeal {
    enum MetadataState: Equatable {
        case absent, unreadable, corrupt, loaded([Secret], sealed: Bool)
        var readyForUpdate: Bool {
            if case .loaded(_, true) = self { return true }
            return false
        }
        var maySave: Bool {
            switch self { case .absent, .loaded: return true; default: return false }
        }
    }

    /// Distinguish a genuinely missing file from inaccessible or corrupt metadata.
    /// Open the exact regular file without following a symlink; do not read
    /// FIFOs or devices and do not silently replace unreadable data.
    static func loadMetadata(at url: URL, key: SymmetricKey?, tightenPermissions: Bool = false) -> MetadataState {
        let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard fd >= 0 else { return errno == ENOENT ? .absent : .unreadable }
        defer { Darwin.close(fd) }
        var before = stat(), after = stat(), current = stat()
        guard fstat(fd, &before) == 0,
              before.st_mode & S_IFMT == S_IFREG, before.st_uid == geteuid(), before.st_nlink == 1,
              before.st_size >= 0, before.st_size <= 64 * 1024 * 1024 else { return .unreadable }
        var bytes = Data()
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let n = buffer.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress!, $0.count) }
            if n < 0 && errno == EINTR { continue }
            guard n >= 0, bytes.count + n <= 64 * 1024 * 1024 else { return .unreadable }
            if n == 0 { break }
            bytes.append(contentsOf: buffer.prefix(n))
        }
        guard fstat(fd, &after) == 0, lstat(url.path, &current) == 0,
              before.st_dev == after.st_dev, before.st_ino == after.st_ino,
              before.st_size == after.st_size, Int(after.st_size) == bytes.count,
              before.st_mtimespec.tv_sec == after.st_mtimespec.tv_sec,
              before.st_mtimespec.tv_nsec == after.st_mtimespec.tv_nsec,
              before.st_ctimespec.tv_sec == after.st_ctimespec.tv_sec,
              before.st_ctimespec.tv_nsec == after.st_ctimespec.tv_nsec,
              current.st_dev == after.st_dev, current.st_ino == after.st_ino
            else { return .unreadable }
        if tightenPermissions && fchmod(fd, 0o600) != 0 { return .unreadable }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let opened = open(bytes, key: key)
        guard let decoded = try? decoder.decode([Secret].self, from: opened.list) else { return .corrupt }
        return .loaded(decoded, sealed: opened.sealed)
    }
    enum MetadataSaveFailure:Error {case changed,writeFailed}

    /// Renames an unreadable file next to itself without replacing anything.
    static func setAside(_ url:URL,now:Date=Date())->URL? {
        let stamp=ISO8601DateFormatter().string(from:now).replacingOccurrences(of:":",with:"-")
        let target=url.deletingLastPathComponent().appendingPathComponent("vault.unreadable-\(stamp).json")
        return renameatx_np(AT_FDCWD,url.path,AT_FDCWD,target.path,UInt32(RENAME_EXCL))==0 ? target:nil
    }

    /// Save only the file state observed at load/previous save. A private
    /// same-directory temp file is fsynced before atomically replacing the
    /// expected metadata; an absent file uses exclusive rename. No malformed
    /// or inaccessible original is ever an eligible expected state.
    static func saveMetadata(at url:URL,list:Data,key:SymmetricKey,trusted:Bool,
                             expected:MetadataState)throws->MetadataState {
        guard expected.maySave,loadMetadata(at:url,key:key)==expected else{throw MetadataSaveFailure.changed}
        let bytes=trusted ? seal(list,key:key) : list
        let decoder=JSONDecoder();decoder.dateDecodingStrategy = .iso8601
        guard bytes.count<=64*1024*1024,(try? decoder.decode([Secret].self,from:list)) != nil
            else{throw MetadataSaveFailure.writeFailed}
        let parent=url.deletingLastPathComponent()
        let directory=Darwin.open(parent.path,O_DIRECTORY|O_RDONLY|O_CLOEXEC)
        guard directory>=0 else{throw MetadataSaveFailure.writeFailed}
        defer{Darwin.close(directory)}
        var info=stat()
        guard fstat(directory,&info)==0,info.st_uid==geteuid(),info.st_mode&0o077==0
            else{throw MetadataSaveFailure.writeFailed}
        // mkstemp creates the file at 0600 in the same private directory.
        var template=Array(parent.appendingPathComponent(".vault-save-XXXXXX").path.utf8CString)
        let fd=mkstemp(&template)
        guard fd>=0 else{throw MetadataSaveFailure.writeFailed}
        let temp=String(cString:template)
        defer{Darwin.close(fd);unlink(temp)}
        guard fcntl(fd,F_SETFD,FD_CLOEXEC)==0 else{throw MetadataSaveFailure.writeFailed}
        try bytes.withUnsafeBytes { raw in
            var offset=0
            while offset<raw.count {
                let n=Darwin.write(fd,raw.baseAddress!.advanced(by:offset),raw.count-offset)
                if n<0 && errno==EINTR{continue}
                guard n>0 else{throw MetadataSaveFailure.writeFailed};offset += n
            }
        }
        guard fsync(fd)==0 else{throw MetadataSaveFailure.writeFailed}
        guard loadMetadata(at:url,key:key)==expected else{throw MetadataSaveFailure.changed}
        let replaced: Int32
        if case .absent=expected {
            replaced=renameatx_np(AT_FDCWD,temp,AT_FDCWD,url.path,UInt32(RENAME_EXCL))
        }else{
            replaced=rename(temp,url.path)
        }
        guard replaced==0,fsync(directory)==0 else{throw MetadataSaveFailure.writeFailed}
        let written=loadMetadata(at:url,key:key)
        guard case .loaded(_,let sealed)=written,sealed==trusted else{throw MetadataSaveFailure.writeFailed}
        return written
    }
}
