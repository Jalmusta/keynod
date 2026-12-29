import Verqod
import CryptoKit
import Darwin
import Foundation
import XCTest

final class UpdateLifecycleTests: XCTestCase {
    private let key = SymmetricKey(size: .bits256)
    private var directory: URL!
    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
    }
    override func tearDownWithError() throws { try FileManager.default.removeItem(at: directory) }

    func testMissingMetadataIsFreshButNotReadyForAnUpdateCandidate() {
        let status = VaultSeal.loadMetadata(at: directory.appendingPathComponent("vault.json"), key: key)
        XCTAssertEqual(status, .absent)
        XCTAssertFalse(status.readyForUpdate)
        XCTAssertTrue(status.maySave)
    }

    func testUnreadableMetadataCannotBeReplacedOrReportReady() throws {
        let file = directory.appendingPathComponent("vault.json")
        try FileManager.default.createDirectory(at: file, withIntermediateDirectories: false)
        let status = VaultSeal.loadMetadata(at: file, key: key)
        XCTAssertEqual(status, .unreadable)
        XCTAssertFalse(status.readyForUpdate)
        XCTAssertFalse(status.maySave)
    }

    func testCorruptMetadataIsNotAnEmptyVaultAndCannotBeOverwritten() throws {
        let file = directory.appendingPathComponent("vault.json")
        let original = Data("invalid vault contents".utf8)
        try original.write(to: file)
        let status = VaultSeal.loadMetadata(at: file, key: key)
        XCTAssertEqual(status, .corrupt)
        XCTAssertFalse(status.readyForUpdate)
        XCTAssertFalse(status.maySave)
        XCTAssertEqual(try Data(contentsOf: file), original)
    }

    func testCandidateRequiresValidSealEvenWhenVaultIsEmpty() throws {
        let file = directory.appendingPathComponent("vault.json")
        let empty = Data("[]".utf8)
        try empty.write(to: file)
        XCTAssertFalse(VaultSeal.loadMetadata(at: file, key: key).readyForUpdate)
        try VaultSeal.seal(empty, key: key).write(to: file)
        XCTAssertTrue(VaultSeal.loadMetadata(at: file, key: key).readyForUpdate)
        XCTAssertFalse(VaultSeal.loadMetadata(at: file, key: nil).readyForUpdate)
        XCTAssertFalse(VaultSeal.loadMetadata(at: file, key: SymmetricKey(size: .bits256)).readyForUpdate)
    }

    func testSymlinkMetadataIsNotFreshOrReadable() throws {
        let target = directory.appendingPathComponent("elsewhere")
        try VaultSeal.seal(Data("[]".utf8), key: key).write(to: target)
        let file = directory.appendingPathComponent("vault.json")
        try FileManager.default.createSymbolicLink(at: file, withDestinationURL: target)
        let status = VaultSeal.loadMetadata(at: file, key: key)
        XCTAssertEqual(status, .unreadable)
        XCTAssertFalse(status.maySave)
        XCTAssertFalse(status.readyForUpdate)
    }

    func testUpdateMarkerBlocksLaunchAndOnlyExactTransactionMayClearIt() throws {
        let marker = UpdateLaunchInterlock(directory: directory)
        let tx = UUID()
        XCTAssertEqual(marker.status(), .clear)
        XCTAssertTrue(try marker.begin(transaction: tx))
        XCTAssertEqual(marker.status(), .pending(tx))
        var launched = false
        XCTAssertThrowsError(try marker.withLaunchPermit { launched = true })
        XCTAssertFalse(launched)
        XCTAssertFalse(try marker.finish(transaction: UUID()))
        XCTAssertEqual(marker.status(), .pending(tx))
        XCTAssertTrue(try marker.finish(transaction: tx))
        try marker.withLaunchPermit { launched = true }
        XCTAssertTrue(launched)
    }

    func testSecondHandoffCannotOverwriteAnExistingTransaction() throws {
        let marker = UpdateLaunchInterlock(directory: directory)
        let first = UUID()
        XCTAssertTrue(try marker.begin(transaction: first))
        XCTAssertFalse(try marker.begin(transaction: UUID()))
        XCTAssertEqual(marker.status(), .pending(first))
    }

    func testDamagedMarkerFailsClosed() throws {
        let marker = UpdateLaunchInterlock(directory: directory)
        try Data("broken".utf8).write(to: directory.appendingPathComponent("verqod-update.pending"))
        XCTAssertEqual(marker.status(), .unavailable)
        XCTAssertThrowsError(try marker.withLaunchPermit {})
        XCTAssertFalse(try marker.begin(transaction: UUID()))
        XCTAssertFalse(try marker.finish(transaction: UUID()))
    }

    func testMarkerSymlinkFailsClosedAndDoesNotAlterTarget() throws {
        let marker = UpdateLaunchInterlock(directory: directory)
        let target = directory.appendingPathComponent("elsewhere")
        let data = Data(UUID().uuidString.utf8)
        try data.write(to: target)
        try FileManager.default.createSymbolicLink(at: directory.appendingPathComponent("verqod-update.pending"),
                                                   withDestinationURL: target)
        XCTAssertEqual(marker.status(), .unavailable)
        XCTAssertThrowsError(try marker.withLaunchPermit {})
        XCTAssertEqual(try Data(contentsOf: target), data)
    }

    func testFirstCLIStartCreatesPrivateLaunchCoordinationDirectory() throws {
        let missing=directory.appendingPathComponent("new-data")
        let marker=UpdateLaunchInterlock(directory:missing)
        try marker.withLaunchPermit {
            var info=stat()
            XCTAssertEqual(lstat(missing.path,&info),0)
            XCTAssertEqual(info.st_mode & 0o777,0o700)
            XCTAssertThrowsError(try marker.begin(transaction:UUID()),"the shared permit must exclude a handoff")
        }
        XCTAssertTrue(try marker.begin(transaction:UUID()))
    }

    func testSharedLaunchPermitExcludesHandoffInAnotherInstance() throws {
        let marker=UpdateLaunchInterlock(directory:directory)
        let competing=UpdateLaunchInterlock(directory:directory)
        try marker.withLaunchPermit {
            XCTAssertThrowsError(try competing.begin(transaction:UUID()))
            XCTAssertEqual(competing.status(),.clear)
        }
        XCTAssertTrue(try competing.begin(transaction:UUID()))
    }

    func testHelperLeaseIsOnlyForExactPendingTransactionAndReleasesOnExit() throws {
        let marker=UpdateLaunchInterlock(directory:directory)
        let tx=UUID()
        XCTAssertThrowsError(try marker.claimHelper(transaction:tx))
        XCTAssertTrue(try marker.begin(transaction:tx))
        XCTAssertThrowsError(try marker.claimHelper(transaction:UUID()))
        var lease:UpdateLaunchInterlock.Lease?=try marker.claimHelper(transaction:tx)
        XCTAssertTrue(marker.helperIsActive())
        withExtendedLifetime(lease){}
        lease=nil
        XCTAssertFalse(marker.helperIsActive())
        XCTAssertEqual(marker.status(),.pending(tx),"a crashed helper never clears the pending transaction")
    }

    func testSavePreservesCorruptFileAndRefusesChangedMetadata() throws {
        let file=directory.appendingPathComponent("vault.json")
        let corrupt=Data("never overwrite corrupt metadata".utf8)
        let empty=Data("[]".utf8)
        try corrupt.write(to:file)
        XCTAssertThrowsError(try VaultSeal.saveMetadata(at:file,list:empty,key:key,trusted:true,expected:.corrupt))
        XCTAssertEqual(try Data(contentsOf:file),corrupt)
        // A stale in-memory snapshot cannot overwrite the new file either.
        XCTAssertThrowsError(try VaultSeal.saveMetadata(at:file,list:empty,key:key,trusted:true,expected:.absent))
        XCTAssertEqual(try Data(contentsOf:file),corrupt)
    }

    func testSaveCreatesDurableSealedMetadataOnlyOnExpectedSnapshot() throws {
        let file=directory.appendingPathComponent("vault.json")
        let empty=Data("[]".utf8)
        let written=try VaultSeal.saveMetadata(at:file,list:empty,key:key,trusted:true,expected:.absent)
        XCTAssertEqual(written,.loaded([],sealed:true))
        XCTAssertEqual(VaultSeal.loadMetadata(at:file,key:key),written)
        var info=stat()
        XCTAssertEqual(lstat(file.path,&info),0)
        XCTAssertEqual(info.st_mode & 0o777,0o600)
    }

    func testOrdinaryQuitCannotInterruptADrainBeforeTheAuthorizedHandoff() {
        XCTAssertFalse(UpdateLaunchInterlock.mayTerminate(updateInProgress:true,handoffReleased:false,recoveryRequired:false,helperActive:false))
        XCTAssertTrue(UpdateLaunchInterlock.mayTerminate(updateInProgress:true,handoffReleased:true,recoveryRequired:false,helperActive:true))
        XCTAssertTrue(UpdateLaunchInterlock.mayTerminate(updateInProgress:false,handoffReleased:false,recoveryRequired:false,helperActive:false))
    }

    func testUnknownHandoffAllowsManualRestartOnlyWhenHelperIsNoLongerActive() {
        XCTAssertFalse(UpdateLaunchInterlock.mayTerminate(updateInProgress:true,handoffReleased:false,recoveryRequired:true,helperActive:true))
        XCTAssertTrue(UpdateLaunchInterlock.mayTerminate(updateInProgress:true,handoffReleased:false,recoveryRequired:true,helperActive:false))
    }

    func testInvalidNewMetadataNeverReplacesPreviouslyValidFile() throws {
        let file=directory.appendingPathComponent("vault.json")
        let valid=VaultSeal.seal(Data("[]".utf8),key:key)
        try valid.write(to:file)
        let expected=VaultSeal.loadMetadata(at:file,key:key)
        XCTAssertThrowsError(try VaultSeal.saveMetadata(at:file,list:Data("invalid".utf8),key:key,trusted:true,expected:expected))
        XCTAssertEqual(try Data(contentsOf:file),valid)
    }

    func testManualStaleMarkerRequiresSealedAdmissionAndExistingProtectedKeys() {
        for status:UpdateLaunchInterlock.Status in [.pending(UUID()),.unavailable] {
            let mode=UpdateLaunchInterlock.startupMode(status:status,helperActive:false,candidateRequested:false)
            XCTAssertEqual(mode,.recovery)
            XCTAssertTrue(mode.requiresExistingKeys)
            XCTAssertTrue(mode.requiresSealedAdmission)
            let gate=UpdateAdmissionGate()
            if mode.requiresSealedAdmission,let ticket=gate.beginDrain(){XCTAssertTrue(gate.seal(ticket))}
            XCTAssertNil(gate.admit(),"recovery launch must not admit a newly connected CLI")
        }
    }

    func testActiveHelperBlocksManualLaunchEvenWhenMarkerUnreadableOrAbsent() {
        for status:UpdateLaunchInterlock.Status in [.clear,.pending(UUID()),.unavailable] {
            XCTAssertEqual(UpdateLaunchInterlock.startupMode(status:status,helperActive:true,candidateRequested:false),.blocked)
        }
    }

    func testCandidateRequiresExactPendingMarkerAndActiveHelper() {
        let tx=UUID()
        let mode=UpdateLaunchInterlock.startupMode(status:.pending(tx),helperActive:true,candidateRequested:true)
        XCTAssertEqual(mode,.candidate)
        XCTAssertTrue(mode.requiresExistingKeys)
        XCTAssertTrue(mode.requiresSealedAdmission)
        XCTAssertEqual(UpdateLaunchInterlock.startupMode(status:.pending(tx),helperActive:false,candidateRequested:true),.blocked)
        XCTAssertEqual(UpdateLaunchInterlock.startupMode(status:.unavailable,helperActive:true,candidateRequested:true),.blocked)
        XCTAssertEqual(UpdateLaunchInterlock.startupMode(status:.clear,helperActive:false,candidateRequested:true),.blocked)
        XCTAssertEqual(UpdateLaunchInterlock.startupMode(status:.clear,helperActive:false,candidateRequested:false),.normal)
    }

    func testFinishWaitsForTransientSharedLockAndNeverClearsDifferentTransaction() throws {
        let marker=UpdateLaunchInterlock(directory:directory)
        let tx=UUID()
        XCTAssertTrue(try marker.begin(transaction:tx))
        let fd=Darwin.open(directory.appendingPathComponent("verqod-update.lock").path,O_RDWR|O_CLOEXEC)
        XCTAssertGreaterThanOrEqual(fd,0)
        guard fd>=0 else{return}
        XCTAssertEqual(flock(fd,LOCK_SH|LOCK_NB),0)
        DispatchQueue.global().asyncAfter(deadline:.now()+0.5){Darwin.close(fd)}
        let start=DispatchTime.now().uptimeNanoseconds
        XCTAssertTrue(try marker.finish(transaction:tx))
        XCTAssertGreaterThanOrEqual(DispatchTime.now().uptimeNanoseconds-start,400_000_000)
        XCTAssertEqual(marker.status(),.clear)
        let newer=UUID()
        XCTAssertTrue(try marker.begin(transaction:newer))
        XCTAssertFalse(try marker.finish(transaction:tx))
        XCTAssertEqual(marker.status(),.pending(newer))
    }

    func testFinishBoundsLongLockContentionAndPreservesMarker() throws {
        let marker=UpdateLaunchInterlock(directory:directory)
        let tx=UUID()
        XCTAssertTrue(try marker.begin(transaction:tx))
        let fd=Darwin.open(directory.appendingPathComponent("verqod-update.lock").path,O_RDWR|O_CLOEXEC)
        XCTAssertGreaterThanOrEqual(fd,0)
        guard fd>=0 else{return}
        defer{Darwin.close(fd)}
        XCTAssertEqual(flock(fd,LOCK_SH|LOCK_NB),0)
        let start=DispatchTime.now().uptimeNanoseconds
        XCTAssertThrowsError(try marker.finish(transaction:tx))
        let elapsed=DispatchTime.now().uptimeNanoseconds-start
        XCTAssertGreaterThanOrEqual(elapsed,1_500_000_000,"bounded retry, not single attempt")
        XCTAssertLessThan(elapsed,3_000_000_000,"no indefinite wait on a held lock")
        XCTAssertEqual(marker.status(),.pending(tx))
    }

    func testRecoveryClaimExcludesActiveHelperAndOnlyExactMarkerCanBeCleared() throws {
        let marker=UpdateLaunchInterlock(directory:directory)
        let tx=UUID()
        XCTAssertTrue(try marker.begin(transaction:tx))
        var helper:UpdateLaunchInterlock.Lease?=try marker.claimHelper(transaction:tx)
        XCTAssertThrowsError(try marker.claimRecovery(transaction:tx))
        withExtendedLifetime(helper){}
        helper=nil
        XCTAssertThrowsError(try marker.claimRecovery(transaction:UUID()))
        let claim=try marker.claimRecovery(transaction:tx)
        XCTAssertTrue(marker.helperIsActive())
        XCTAssertThrowsError(try marker.claimHelper(transaction:tx))
        XCTAssertEqual(marker.status(),.pending(tx))
        // This pure marker test deliberately supplies no signed authorization.
        // Production invokes finish only after the engine's authenticated receipt.
        XCTAssertTrue(try marker.finishRecovery(claim))
        XCTAssertEqual(marker.status(),.clear)
        XCTAssertFalse(try marker.finishRecovery(claim))
    }

    func testRecoveryRefusesReplacedMarkerEvenWithIdenticalTransaction() throws {
        let marker=UpdateLaunchInterlock(directory:directory)
        let tx=UUID()
        XCTAssertTrue(try marker.begin(transaction:tx))
        let claim=try marker.claimRecovery(transaction:tx)
        let file=directory.appendingPathComponent("verqod-update.pending")
        let displaced=directory.appendingPathComponent("displaced-marker")
        try FileManager.default.moveItem(at:file,to:displaced)
        try Data(tx.uuidString.utf8).write(to:file)
        XCTAssertEqual(chmod(file.path,0o600),0)
        XCTAssertEqual(marker.status(),.pending(tx))
        XCTAssertFalse(try marker.finishRecovery(claim))
        XCTAssertEqual(marker.status(),.pending(tx))
    }

    func testMalformedMarkerCannotReceiveARecoveryClaim() throws {
        let marker=UpdateLaunchInterlock(directory:directory)
        let file=directory.appendingPathComponent("verqod-update.pending")
        let partial=Data("partial".utf8)
        try partial.write(to:file)
        XCTAssertThrowsError(try marker.claimRecovery(transaction:UUID()))
        XCTAssertEqual(try Data(contentsOf:file),partial)
        XCTAssertEqual(marker.status(),.unavailable)
    }

    func testMalformedRegularMarkerRecoveryBindsExactInodeAndContent() throws {
        let marker=UpdateLaunchInterlock(directory:directory)
        let file=directory.appendingPathComponent("verqod-update.pending")
        try Data("partial".utf8).write(to:file)
        XCTAssertEqual(chmod(file.path,0o600),0)
        XCTAssertTrue(marker.canClaimMalformedRecovery())
        let claim=try marker.claimMalformedRecovery()
        XCTAssertEqual(claim.markerDigest.count,32)
        XCTAssertTrue(marker.helperIsActive())
        XCTAssertThrowsError(try marker.claimMalformedRecovery())
        let displaced=directory.appendingPathComponent("displaced")
        try FileManager.default.moveItem(at:file,to:displaced)
        try Data("partial".utf8).write(to:file)
        XCTAssertEqual(chmod(file.path,0o600),0)
        XCTAssertFalse(try marker.finishMalformedRecovery(claim))
        XCTAssertEqual(marker.status(),.unavailable)
    }

    func testEmptyTruncatedMarkerCanBePreciselyRecoveredButUnsafeFileCannot() throws {
        let marker=UpdateLaunchInterlock(directory:directory)
        let file=directory.appendingPathComponent("verqod-update.pending")
        try Data().write(to:file)
        XCTAssertEqual(chmod(file.path,0o600),0)
        let claim=try marker.claimMalformedRecovery()
        XCTAssertTrue(try marker.finishMalformedRecovery(claim))
        XCTAssertEqual(marker.status(),.clear)
        let target=directory.appendingPathComponent("unrelated")
        try Data("untouched".utf8).write(to:target)
        try FileManager.default.createSymbolicLink(at:file,withDestinationURL:target)
        XCTAssertFalse(marker.canClaimMalformedRecovery())
        XCTAssertThrowsError(try marker.claimMalformedRecovery())
        XCTAssertEqual(try Data(contentsOf:target),Data("untouched".utf8))
    }

    func testHelperActivityDistinguishesHeldLockFromUnsafeDirectory() throws {
        let marker=UpdateLaunchInterlock(directory:directory)
        XCTAssertEqual(marker.helperActivity(),.inactive)
        let tx=UUID()
        XCTAssertTrue(try marker.begin(transaction:tx))
        do {
            let held=try marker.claimHelper(transaction:tx)
            XCTAssertEqual(marker.helperActivity(),.active)
            withExtendedLifetime(held){}
        }
        XCTAssertEqual(chmod(directory.path,0o755),0)
        defer{_ = chmod(directory.path,0o700)}
        XCTAssertEqual(marker.helperActivity(),.unavailable)
        XCTAssertTrue(marker.helperIsActive(),"unsafe must remain fail-closed")
        XCTAssertEqual(marker.status(),.unavailable)
        XCTAssertThrowsError(try marker.begin(transaction:UUID()))
    }

    func testBuildWithoutUpdaterIgnoresStrayMarkerAndLock() throws {
        let configured=UpdateLaunchInterlock(directory:directory)
        let tx=UUID()
        XCTAssertTrue(try configured.begin(transaction:tx))
        let held=try configured.claimHelper(transaction:tx)
        defer{withExtendedLifetime(held){}}
        let plain=UpdateLaunchInterlock(directory:directory,updaterConfigured:false)
        XCTAssertEqual(plain.status(),.clear)
        XCTAssertEqual(plain.helperActivity(),.inactive)
        XCTAssertEqual(try plain.withLaunchPermit{7},7)
        XCTAssertEqual(UpdateLaunchInterlock.startupMode(status:plain.status(),helperActive:plain.helperIsActive(),candidateRequested:false),.normal)
        XCTAssertEqual(configured.status(),.pending(tx),"the marker is left for a build that can resolve it")
    }

    func testLooseDataFolderIsRepairedButLinksAreNot() throws {
        let marker=UpdateLaunchInterlock(directory:directory)
        XCTAssertEqual(chmod(directory.path,0o755),0)
        XCTAssertEqual(marker.helperActivity(),.unavailable)
        marker.tightenDirectoryPermissions()
        XCTAssertEqual(marker.helperActivity(),.inactive)
        XCTAssertEqual(chmod(directory.path,0o770),0)
        marker.tightenDirectoryPermissions()
        XCTAssertEqual(marker.helperActivity(),.unavailable,"others could have changed what is inside")
        XCTAssertEqual(chmod(directory.path,0o700),0)
        let real=directory.appendingPathComponent("real"),link=directory.appendingPathComponent("link")
        XCTAssertEqual(mkdir(real.path,0o700),0);XCTAssertEqual(chmod(real.path,0o755),0)
        try FileManager.default.createSymbolicLink(at:link,withDestinationURL:real)
        UpdateLaunchInterlock(directory:link).tightenDirectoryPermissions()
        var info=stat();XCTAssertEqual(stat(real.path,&info),0);XCTAssertEqual(info.st_mode&0o777,0o755)
    }

    func testUnreadableVaultIsSetAsideWithoutReplacingAnything() throws {
        let file=directory.appendingPathComponent("vault.json"),now=Date(timeIntervalSince1970:1_800_000_000)
        try Data("broken".utf8).write(to:file)
        let moved=try XCTUnwrap(VaultSeal.setAside(file,now:now))
        XCTAssertEqual(try Data(contentsOf:moved),Data("broken".utf8))
        XCTAssertFalse(FileManager.default.fileExists(atPath:file.path))
        try Data("second".utf8).write(to:file)
        XCTAssertNil(VaultSeal.setAside(file,now:now),"an earlier copy is never replaced")
        XCTAssertEqual(try Data(contentsOf:file),Data("second".utf8))
        XCTAssertEqual(try Data(contentsOf:moved),Data("broken".utf8))
    }

    func testVaultAccessKeepsMarkerAndExcludesHelper() throws {
        let marker=UpdateLaunchInterlock(directory:directory)
        XCTAssertThrowsError(try marker.claimVaultAccess(),"nothing to recover from")
        let tx=UUID()
        XCTAssertTrue(try marker.begin(transaction:tx))
        do {
            let helper=try marker.claimHelper(transaction:tx)
            XCTAssertThrowsError(try marker.claimVaultAccess(),"a running helper keeps the vault closed")
            withExtendedLifetime(helper){}
        }
        do {
            let access=try marker.claimVaultAccess()
            XCTAssertEqual(marker.status(),.pending(tx))
            XCTAssertThrowsError(try marker.claimHelper(transaction:tx))
            XCTAssertThrowsError(try marker.withLaunchPermit{})
            withExtendedLifetime(access){}
        }
        XCTAssertEqual(marker.status(),.pending(tx),"updates stay blocked afterwards")
        XCTAssertEqual(UpdateLaunchInterlock.startupMode(status:marker.status(),helperActive:false,candidateRequested:false),.recovery)
    }

    func testVaultAccessWithDamagedMarkerLeavesItUntouched() throws {
        let marker=UpdateLaunchInterlock(directory:directory)
        let file=directory.appendingPathComponent("verqod-update.pending")
        try Data("trunc".utf8).write(to:file)
        XCTAssertEqual(chmod(file.path,0o600),0)
        XCTAssertEqual(marker.status(),.unavailable)
        let access=try marker.claimVaultAccess()
        withExtendedLifetime(access){}
        XCTAssertEqual(try Data(contentsOf:file),Data("trunc".utf8))
    }

    func testRequestsNeedAClearMarkerOrExplicitApproval() {
        for status:UpdateLaunchInterlock.Status in [.pending(UUID()),.unavailable] {
            XCTAssertFalse(UpdateLaunchInterlock.admitsRequests(status:status,vaultAccessGranted:false))
            XCTAssertTrue(UpdateLaunchInterlock.admitsRequests(status:status,vaultAccessGranted:true))
        }
        XCTAssertTrue(UpdateLaunchInterlock.admitsRequests(status:.clear,vaultAccessGranted:false))
    }

    func testNonregularHelperLockIsUnavailableNotActive() throws {
        let marker=UpdateLaunchInterlock(directory:directory)
        let target=directory.appendingPathComponent("target")
        let lock=directory.appendingPathComponent("verqod-helper.active")
        try Data("untouched".utf8).write(to:target)
        try FileManager.default.createSymbolicLink(at:lock,withDestinationURL:target)
        XCTAssertEqual(marker.helperActivity(),.unavailable)
        XCTAssertTrue(marker.helperIsActive())
        XCTAssertEqual(try Data(contentsOf:target),Data("untouched".utf8))
    }

    func testCancellationOnlyBeforeHostExitAuthorization() {
        for phase:UpdateLaunchInterlock.InstallPhase in [.downloading,.draining,.staging] {
            XCTAssertTrue(phase.canCancel)
        }
        for phase:UpdateLaunchInterlock.InstallPhase in [.idle,.cancelling,.released] {
            XCTAssertFalse(phase.canCancel)
        }
    }
}
