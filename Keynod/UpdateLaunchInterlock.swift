import CryptoKit
import Darwin
import Foundation

/// User-local, advisory fail-closed launch interlock. The marker is NOT an
/// install authorization or a protected checkpoint: the signed helper still
/// authenticates the exact host, release and kernel exit independently.
/// Only our living host's verified aborted handoff, or the exact helper's
/// committed/restored transaction, may remove its marker.
struct UpdateLaunchInterlock {
    enum Status: Equatable { case clear, pending(UUID), unavailable }
    struct Failure: Error, CustomStringConvertible {
        let description = "Keynod is updating or needs update recovery. Open Keynod manually to see the recovery instructions; no automatic launch was attempted."
    }

    let directory: URL
    /// False in a build without a signed updater configuration. Such a build
    /// can neither start nor finish an update, so a stray marker or lock file
    /// must not close its vault.
    var updaterConfigured = true
    private static let marker = "verqod-update.pending"
    private static let lockFile = "verqod-update.lock"
    private static let helperLock = "verqod-helper.active"

    final class Lease: @unchecked Sendable {
        private let fd: Int32
        fileprivate init(_ fd: Int32) { self.fd = fd }
        deinit { close(fd) }
    }

    private func openDirectory() -> Int32 { openDirectoryResult().fd }

    /// Captures `errno` before anything else can change it.
    private func openDirectoryResult() -> (fd: Int32, error: Int32) {
        let (fd, error) = directory.path.withCString { path -> (Int32, Int32) in
            let fd = Darwin.open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            return (fd, fd < 0 ? errno : 0)
        }
        guard fd >= 0 else { return (-1, error) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFDIR,
              info.st_uid == geteuid(), info.st_mode & 0o077 == 0 else {
            close(fd); return (-1, EACCES)
        }
        return (fd, 0)
    }

    /// A folder restored or copied with loose permissions is made private
    /// again, as earlier versions did at launch. Only this user's own real
    /// folder is touched, and not one that others could have written to.
    func tightenDirectoryPermissions() {
        let fd = directory.path.withCString { Darwin.open($0, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) }
        guard fd >= 0 else { return }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFDIR, info.st_uid == geteuid(),
              info.st_mode & 0o077 != 0, info.st_mode & 0o022 == 0 else { return }
        _ = fchmod(fd, 0o700)
    }

    private func regularFile(_ fd: Int32, size: Int? = nil) -> Bool {
        var info = stat()
        return fstat(fd, &info) == 0 && info.st_mode & S_IFMT == S_IFREG &&
               info.st_uid == geteuid() && info.st_nlink == 1 && info.st_mode & 0o777 == 0o600 &&
               (size == nil || info.st_size == off_t(size!))
    }

    private func lock(_ directory: Int32, name: String = Self.lockFile, how: Int32,
                      waitMilliseconds:Int=0) throws -> Lease {
        let fd = openat(directory, name, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0o600)
        guard fd >= 0 else { throw Failure() }
        var acquired=false
        defer{if !acquired{close(fd)}}
        guard regularFile(fd,size:0) else{throw Failure()}
        let deadline=DispatchTime.now().uptimeNanoseconds+UInt64(waitMilliseconds)*1_000_000
        while true {
            if flock(fd,how|LOCK_NB)==0 {
                // The acquired lock must still be the named private file.
                var held=stat(),named=stat()
                guard fstat(fd,&held)==0,fstatat(directory,name,&named,AT_SYMLINK_NOFOLLOW)==0,
                      held.st_dev==named.st_dev,held.st_ino==named.st_ino,regularFile(fd,size:0)
                    else{throw Failure()}
                acquired=true
                return Lease(fd)
            }
            guard errno==EWOULDBLOCK || errno==EINTR || errno==EAGAIN,
                  DispatchTime.now().uptimeNanoseconds<deadline else{throw Failure()}
            usleep(10_000)
        }
    }

    fileprivate struct MarkerIdentity:Equatable, Sendable {
        let transaction:UUID
        let device:UInt64, inode:UInt64
        let modificationSeconds:Int, modificationNanos:Int
        let changeSeconds:Int, changeNanos:Int
        init(_ transaction:UUID,_ value:stat) {
            self.transaction=transaction
            device=UInt64(bitPattern:Int64(value.st_dev));inode=UInt64(value.st_ino)
            modificationSeconds=value.st_mtimespec.tv_sec;modificationNanos=value.st_mtimespec.tv_nsec
            changeSeconds=value.st_ctimespec.tv_sec;changeNanos=value.st_ctimespec.tv_nsec
        }
    }
    private enum Observation {case clear,pending(MarkerIdentity),unavailable}

    private func observeMarker(_ directory:Int32)->Observation {
        let fd=openat(directory,Self.marker,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK)
        guard fd>=0 else{return errno==ENOENT ? .clear:.unavailable}
        defer{close(fd)}
        var before=stat(),after=stat(),named=stat()
        guard regularFile(fd,size:36),fstat(fd,&before)==0 else{return .unavailable}
        var buffer=[UInt8](repeating:0,count:36)
        let count=buffer.withUnsafeMutableBytes{Darwin.read(fd,$0.baseAddress!,$0.count)}
        guard count==36,let string=String(bytes:buffer,encoding:.utf8),
              let id=UUID(uuidString:string),id.uuidString==string,
              fstat(fd,&after)==0,fstatat(directory,Self.marker,&named,AT_SYMLINK_NOFOLLOW)==0,
              regularFile(fd,size:36),
              MarkerIdentity(id,before)==MarkerIdentity(id,after),
              MarkerIdentity(id,after)==MarkerIdentity(id,named) else{return .unavailable}
        return .pending(MarkerIdentity(id,after))
    }

    private func readStatus(_ directory:Int32)->Status {
        switch observeMarker(directory) {
        case .clear:return .clear
        case .pending(let identity):return .pending(identity.transaction)
        case .unavailable:return .unavailable
        }
    }

    func status() -> Status {
        guard updaterConfigured else { return .clear }
        let (fd, error) = openDirectoryResult()
        guard fd >= 0 else { return error == ENOENT ? .clear : .unavailable }
        defer { close(fd) }
        return readStatus(fd)
    }

    /// Serialize against the CLI holding a shared launch permit. Never replace
    /// a pending marker (including malformed or tampered markers).
    func begin(transaction: UUID) throws -> Bool {
        let dir = openDirectory()
        guard dir >= 0 else { throw Failure() }
        defer { close(dir) }
        let lease = try lock(dir, how: LOCK_EX)
        defer { withExtendedLifetime(lease) {} }
        guard readStatus(dir) == .clear else { return false }
        let fd = openat(dir, Self.marker, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        let bytes = Data(transaction.uuidString.utf8)
        guard bytes.withUnsafeBytes({ Darwin.write(fd, $0.baseAddress!, $0.count) }) == bytes.count,
              fsync(fd) == 0, fsync(dir) == 0 else { throw Failure() }
        return true
    }

    func finish(transaction: UUID) throws -> Bool {
        let dir = openDirectory()
        guard dir >= 0 else { throw Failure() }
        defer { close(dir) }
        // A CLI may briefly hold the shared lock as it refuses the pending
        // marker. Retry for at most two seconds, not forever.
        let lease = try lock(dir, how: LOCK_EX, waitMilliseconds:2_000)
        defer { withExtendedLifetime(lease) {} }
        guard readStatus(dir) == .pending(transaction) else { return false }
        guard unlinkat(dir, Self.marker, 0) == 0, fsync(dir) == 0 else { throw Failure() }
        return true
    }

    /// Held until LaunchServices has received the open request, preventing the
    /// host from starting a transaction in the check-to-launch gap.
    func withLaunchPermit<T>(_ operation: () throws -> T) throws -> T {
        guard updaterConfigured else { return try operation() }
        var (dir, error) = openDirectoryResult()
        if dir < 0 {
            // A first CLI start may create only the private coordination
            // directory, never a vault/key. This closes even the fresh-install
            // check-to-launch gap with an exclusive marker creation.
            guard error == ENOENT,
                  mkdir(directory.path,0o700)==0 || errno==EEXIST else{throw Failure()}
            (dir, error) = openDirectoryResult()
        }
        guard dir>=0 else{throw Failure()}
        defer { close(dir) }
        let lease = try lock(dir, how: LOCK_SH)
        defer { withExtendedLifetime(lease) {} }
        guard readStatus(dir) == .clear else { throw Failure() }
        return try operation()
    }

    /// Held only by the exact helper process while it performs this update.
    /// A manually launched app during an active replacement exits before
    /// touching the vault; a stale marker instead gives explicit recovery UI.
    func claimHelper(transaction: UUID) throws -> Lease {
        let dir = openDirectory()
        guard dir >= 0 else { throw Failure() }
        defer { close(dir) }
        let lease = try lock(dir, name: Self.helperLock, how: LOCK_EX)
        guard readStatus(dir) == .pending(transaction) else { throw Failure() }
        return lease
    }

    enum HelperActivity:Equatable {case inactive,active,unavailable}
    /// Only an observed lock contention on the validated named private
    /// file counts as active; inaccessible, unsafe or substituted paths
    /// are unavailable. Both remain fail-closed for ordinary admission.
    func helperActivity()->HelperActivity {
        guard updaterConfigured else{return .inactive}
        let (dir,error)=openDirectoryResult()
        guard dir>=0 else{return error == ENOENT ? .inactive:.unavailable}
        defer{close(dir)}
        let fd=openat(dir,Self.helperLock,O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,0o600)
        guard fd>=0 else{return .unavailable}
        defer{close(fd)}
        guard regularFile(fd,size:0) else{return .unavailable}
        let rc=flock(fd,LOCK_EX|LOCK_NB)
        let lockError=errno
        var held=stat(),named=stat()
        guard fstat(fd,&held)==0,fstatat(dir,Self.helperLock,&named,AT_SYMLINK_NOFOLLOW)==0,
              held.st_dev==named.st_dev,held.st_ino==named.st_ino,regularFile(fd,size:0)
        else{return .unavailable}
        if rc==0{return .inactive}
        return lockError==EWOULDBLOCK || lockError==EAGAIN ? .active:.unavailable
    }
    func helperIsActive()->Bool {helperActivity() != .inactive}
    /// Ordinary quit during drain could lose unsaved metadata or strand an
    /// authorized helper. Permit only the intended handoff or a manual recovery
    /// restart after the helper is no longer active.
    static func mayTerminate(updateInProgress:Bool,handoffReleased:Bool,recoveryRequired:Bool,helperActive:Bool)->Bool {
        !updateInProgress || handoffReleased || (recoveryRequired && !helperActive)
    }
    enum StartupMode:Equatable {
        case normal,candidate,recovery,blocked
        var requiresExistingKeys:Bool{self == .candidate || self == .recovery}
        var requiresSealedAdmission:Bool{requiresExistingKeys}
    }
    /// The durable marker governs admission BEFORE the GUI opens a vault or
    /// binds a socket, including manual launches after an interrupted update.
    static func startupMode(status:Status,helperActive:Bool,candidateRequested:Bool)->StartupMode {
        if candidateRequested {
            if case .pending=status,helperActive{return .candidate}
            return .blocked
        }
        if helperActive{return .blocked}
        return status == .clear ? .normal:.recovery
    }

    /// A recovery claim retains the same exclusive activity lease used by
    /// update helpers. It binds the precise observed marker inode/contents and
    /// private directory. The claim grants NO release or recovery authority.
    /// Only after independent signed helper verification + user authorization
    /// may the host invoke finishRecovery.
    final class RecoveryClaim: @unchecked Sendable {
        fileprivate let lease:Lease
        fileprivate let directoryDevice:UInt64,directoryInode:UInt64
        private let observed:MarkerIdentity
        var transaction:UUID{observed.transaction}
        fileprivate init(lease:Lease, directory:stat, observed:MarkerIdentity) {
            self.lease=lease;directoryDevice=UInt64(bitPattern:Int64(directory.st_dev))
            directoryInode=UInt64(directory.st_ino);self.observed=observed
        }
        fileprivate func matches(_ candidate:MarkerIdentity)->Bool{observed==candidate}
    }
    func claimRecovery(transaction:UUID)throws->RecoveryClaim {
        let dir=openDirectory()
        guard dir>=0 else{throw Failure()}
        defer{close(dir)}
        let lease=try lock(dir,name:Self.helperLock,how:LOCK_EX)
        let markerLease=try lock(dir,how:LOCK_EX,waitMilliseconds:2_000)
        defer{withExtendedLifetime(markerLease){}}
        var info=stat()
        guard fstat(dir,&info)==0,case .pending(let marker)=observeMarker(dir),
              marker.transaction==transaction else{throw Failure()}
        return RecoveryClaim(lease:lease,directory:info,observed:marker)
    }
    func finishRecovery(_ claim:RecoveryClaim)throws->Bool {
        let dir=openDirectory()
        guard dir>=0 else{throw Failure()}
        defer{close(dir);withExtendedLifetime(claim){}}
        var info=stat()
        guard fstat(dir,&info)==0,UInt64(bitPattern:Int64(info.st_dev))==claim.directoryDevice,
              UInt64(info.st_ino)==claim.directoryInode else{return false}
        let markerLease=try lock(dir,how:LOCK_EX,waitMilliseconds:2_000)
        defer{withExtendedLifetime(markerLease){}}
        guard case .pending(let current)=observeMarker(dir),claim.matches(current) else{return false}
        guard unlinkat(dir,Self.marker,0)==0,fsync(dir)==0 else{throw Failure()}
        return true
    }

    /// Lets the person use the vault while an unfinished update stays
    /// unresolved. It keeps the marker, grants no update authority, and holds
    /// the helper's exclusive lock for this process's lifetime, so no helper
    /// can replace the app while the vault is open.
    func claimVaultAccess()throws->Lease {
        let dir=openDirectory()
        guard dir>=0 else{throw Failure()}
        defer{close(dir)}
        let lease=try lock(dir,name:Self.helperLock,how:LOCK_EX)
        guard readStatus(dir) != .clear else{throw Failure()}
        return lease
    }
    /// Requests need no pending update, or this process's explicit approval.
    static func admitsRequests(status:Status,vaultAccessGranted:Bool)->Bool {
        status == .clear || vaultAccessGranted
    }

    /// A crash can leave a private regular marker partly written. This
    /// record binds its actual inode, stat times and byte hash without
    /// pretending a truncated value contains an original transaction UUID.
    fileprivate struct MalformedIdentity:Equatable,Sendable {
        let device:UInt64,inode:UInt64, size:Int64
        let msec:Int,mnsec:Int,csec:Int,cnsec:Int
        let bytesHash:Data
        init(_ info:stat,bytes:Data) {
            device=UInt64(bitPattern:Int64(info.st_dev));inode=UInt64(info.st_ino);size=info.st_size
            msec=info.st_mtimespec.tv_sec;mnsec=info.st_mtimespec.tv_nsec
            csec=info.st_ctimespec.tv_sec;cnsec=info.st_ctimespec.tv_nsec
            bytesHash=Data(SHA256.hash(data:bytes))
        }
        var digest:Data {
            let header=Data("keynod-malformed-marker-v1|\(device)|\(inode)|\(size)|\(msec)|\(mnsec)|\(csec)|\(cnsec)|".utf8)
            return Data(SHA256.hash(data:header+bytesHash))
        }
    }
    private func observeMalformed(_ dir:Int32)->MalformedIdentity? {
        let fd=openat(dir,Self.marker,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK)
        guard fd>=0 else{return nil}
        defer{close(fd)}
        var before=stat(),after=stat(),named=stat()
        guard regularFile(fd),fstat(fd,&before)==0,before.st_size>=0,before.st_size<=36 else{return nil}
        // Read one byte beyond the maximum to detect growth; no unbounded IO.
        var buffer=[UInt8](repeating:0,count:37)
        let count=buffer.withUnsafeMutableBytes{Darwin.read(fd,$0.baseAddress!,$0.count)}
        guard count==Int(before.st_size),count>=0 else{return nil}
        let bytes=Data(buffer.prefix(count))
        if count==36,let value=String(data:bytes,encoding:.utf8),
           let id=UUID(uuidString:value),id.uuidString==value{return nil}
        guard fstat(fd,&after)==0,fstatat(dir,Self.marker,&named,AT_SYMLINK_NOFOLLOW)==0,
              regularFile(fd),named.st_mode & S_IFMT==S_IFREG,named.st_uid==geteuid(),
              named.st_nlink==1,named.st_mode & 0o777==0o600,
              MalformedIdentity(before,bytes:bytes)==MalformedIdentity(after,bytes:bytes),
              MalformedIdentity(after,bytes:bytes)==MalformedIdentity(named,bytes:bytes)
        else{return nil}
        return MalformedIdentity(after,bytes:bytes)
    }
    func canClaimMalformedRecovery()->Bool {
        let dir=openDirectory()
        guard dir>=0 else{return false}
        defer{close(dir)}
        return observeMalformed(dir) != nil
    }
    final class MalformedRecoveryClaim:@unchecked Sendable {
        fileprivate let lease:Lease
        fileprivate let directoryDevice:UInt64,directoryInode:UInt64
        fileprivate let observed:MalformedIdentity
        /// A fresh case identifier, NOT an alleged historical transaction.
        let caseID=UUID()
        var markerDigest:Data{observed.digest}
        fileprivate init(lease:Lease,directory:stat,observed:MalformedIdentity){
            self.lease=lease;directoryDevice=UInt64(bitPattern:Int64(directory.st_dev))
            directoryInode=UInt64(directory.st_ino);self.observed=observed
        }
    }
    func claimMalformedRecovery()throws->MalformedRecoveryClaim {
        let dir=openDirectory()
        guard dir>=0 else{throw Failure()}
        defer{close(dir)}
        let lease=try lock(dir,name:Self.helperLock,how:LOCK_EX)
        let markerLease=try lock(dir,how:LOCK_EX,waitMilliseconds:2_000)
        defer{withExtendedLifetime(markerLease){}}
        var info=stat()
        guard fstat(dir,&info)==0,let marker=observeMalformed(dir) else{throw Failure()}
        return MalformedRecoveryClaim(lease:lease,directory:info,observed:marker)
    }
    func finishMalformedRecovery(_ claim:MalformedRecoveryClaim)throws->Bool {
        let dir=openDirectory()
        guard dir>=0 else{throw Failure()}
        defer{close(dir);withExtendedLifetime(claim){}}
        var info=stat()
        guard fstat(dir,&info)==0,UInt64(bitPattern:Int64(info.st_dev))==claim.directoryDevice,
              UInt64(info.st_ino)==claim.directoryInode else{return false}
        let lease=try lock(dir,how:LOCK_EX,waitMilliseconds:2_000)
        defer{withExtendedLifetime(lease){}}
        guard let current=observeMalformed(dir),current==claim.observed else{return false}
        guard unlinkat(dir,Self.marker,0)==0,fsync(dir)==0 else{throw Failure()}
        return true
    }

    enum InstallPhase:Equatable {
        case idle,downloading,draining,staging,cancelling,released
        var canCancel:Bool{self == .downloading || self == .draining || self == .staging}
    }
}
