import AppKit
import Combine
import Foundation
import CoreFoundation
import Security
import Verqod

extension UpdateLaunchInterlock {
    /// Whether this executable's signed Info.plist carries an updater
    /// configuration. No published build does yet.
    private static let builtWithUpdater:Bool = {
        var code:SecCode?,staticCode:SecStaticCode?,info:CFDictionary?
        guard SecCodeCopySelf([],&code)==errSecSuccess,let code,
              SecCodeCopyStaticCode(code,[],&staticCode)==errSecSuccess,let staticCode,
              SecCodeCopySigningInformation(staticCode,SecCSFlags(rawValue:kSecCSSigningInformation),&info)==errSecSuccess,
              let values=info as? [String:Any],let plist=values[kSecCodeInfoPList as String] as? [String:Any]
            else{return false}
        return plist["VerqodConfiguration"] != nil
    }()
    /// The interlock of this app and its `keynod` command.
    static var app:Self {.init(directory:Store.dataDir,updaterConfigured:builtWithUpdater)}
}

/// Release builds opt in only through sealed configuration and the pinned,
/// signed nested helper. No updater network requests from unsigned builds.
@MainActor
final class KeynodUpdateController: ObservableObject {
    static let shared=KeynodUpdateController()
    private let manual=URL(string:"https://github.com/OnurrUgur/keynod/releases")!
    private var busy=false
    private var timer:Timer?
    private var handoff:VerqodHostHandoff?
    private var interlock:UpdateLaunchInterlock { .app }
    @Published private(set) var statusMessage:String?
    @Published private(set) var availableVersion:String?
    @Published private(set) var checkpointNeedsRepair=false
    @Published private(set) var lastSuccessfulCheck:Date? =
        UserDefaults.standard.object(forKey:Prefs.Key.lastSuccessfulUpdateCheck) as? Date
    private var recoveryBlocked=false
    private var handoffReleased=false
    private var installTask:Task<Void,Never>?
    @Published private(set) var installPhase:UpdateLaunchInterlock.InstallPhase = .idle
    @Published private(set) var recoveryOnlyMode=false
    @Published private(set) var recoveryCanVerify=false
    @Published private(set) var recoveryBusy=false
    @Published private(set) var recoveryCompleted=false

    func allowsTermination() -> Bool {
        if recoveryBusy{return false}
        let inProgress=Store.shared.updateInProgress
        return UpdateLaunchInterlock.mayTerminate(updateInProgress:inProgress,
            handoffReleased:handoffReleased,recoveryRequired:recoveryBlocked,
            helperActive:inProgress && recoveryBlocked && interlock.helperIsActive())
    }

    func explainBlockedQuit() {
        if recoveryBusy {
            statusMessage="Recovery verification is still running. Wait for its verified result or cancel the macOS approval."
        }else if installPhase.canCancel {
            statusMessage="Keynod is preparing a verified replacement. Choose Cancel Update or wait; quitting now is not safe."
        }else if installPhase == .cancelling {
            statusMessage="Cancelling safely. Keynod must first verify that its exact helper has stopped."
        }else {
            statusMessage="Quit is temporarily blocked while an authorized helper may still be active."
        }
    }

    func cancelInstallation() {
        guard installPhase.canCancel,let installTask else{return}
        installPhase = .cancelling
        statusMessage="Cancelling safely. Please wait for the download or owned helper to stop."
        // Do not cancel an unobserved child, reopen the gate or clear a marker.
        // The installation task checks cancellation and waits for exact abort proof.
        installTask.cancel()
    }

    /// Configuration is read from the current code signature, not a mutable
    /// Bundle Info.plist cache. The exact Developer ID policy is verified
    /// immediately after extracting the signed values, before any network I/O.
    private nonisolated static func configuredClient()throws->VerqodHostClient? {
        guard !DevMode.isOn else{return nil}
        var code:SecCode?,staticCode:SecStaticCode?,info:CFDictionary?
        guard SecCodeCopySelf([], &code)==errSecSuccess,let code,
              SecCodeCheckValidity(code,[],nil)==errSecSuccess,
              SecCodeCopyStaticCode(code,[],&staticCode)==errSecSuccess,let staticCode,
              SecCodeCopySigningInformation(staticCode,SecCSFlags(rawValue:kSecCSSigningInformation),&info)==errSecSuccess,
              let values=info as? [String:Any],let plist=values[kSecCodeInfoPList as String] as? [String:Any]
            else{return nil}
        guard let config=plist["VerqodConfiguration"] as? [String:Any] else{return nil}
        func text(_ key:String)throws->String {
            guard let value=config[key] as? String,!value.isEmpty else{throw UpdateError.invalidConfiguration};return value
        }
        func integer(_ key:String)throws->UInt64 {
            guard let value=config[key] as? UInt64,value>0 else{throw UpdateError.invalidConfiguration};return value
        }
        guard let rawRoot=Data(base64Encoded:try text("RootPublicKey")),
              let version=plist["CFBundleShortVersionString"] as? String,
              let buildText=plist["CFBundleVersion"] as? String,let build=UInt64(buildText),
              let executable=plist["CFBundleExecutable"] as? String,
              let rawEntitlements=config["HostEntitlements"] as? [String:Any] else{throw UpdateError.invalidConfiguration}
        var entitlements:[String:BundleEntitlementValue]=[:]
        for (key,value) in rawEntitlements {
            if let string=value as? String {entitlements[key] = .text(string)}
            else if let strings=value as? [String]{entitlements[key] = .texts(strings)}
            else if let number=value as? NSNumber,CFGetTypeID(number)==CFBooleanGetTypeID(){entitlements[key] = .flag(number.boolValue)}
            else{throw UpdateError.invalidConfiguration}
        }
        let hostID=try text("HostBundleIdentifier")
        guard plist["CFBundleIdentifier"] as? String==hostID,
              try text("HostVersion")==version,try integer("HostBuild")==build,try text("HostExecutable")==executable
            else{throw UpdateError.invalidConfiguration}
        let host=try ApplicationBundlePolicy(teamID:try text("TeamID"),bundleID:hostID,version:version,
            build:build,executable:executable,entitlements:entitlements)
        // Never perform an updater network check from an unsigned build.
        _=try ApplicationBundleVerifier.verify(at:Bundle.main.bundleURL,policy:host)
        let os=ProcessInfo.processInfo.operatingSystemVersion
        let configValue=try VerqodConfiguration(hostPolicy:host,officialBuild:true,rootPublicKey:rawRoot,
            minimumEpoch:try integer("MinimumEpoch"),minimumSequence:try integer("MinimumSequence"),
            minimumLaunchableBuild:try integer("MinimumLaunchableBuild"),
            runningOS:"\(os.majorVersion).\(os.minorVersion).\(os.patchVersion)",releaseBase:try text("ReleaseBase"),
            assetPrefix:try text("AssetPrefix"),maximumAssetBytes:64*1024*1024,
            authorizationEndpoint:try text("AuthorizationURL"),manifestEndpoint:try text("ManifestURL"),
            manualReleaseURL:"https://github.com/OnurrUgur/keynod/releases",redirectHosts:Set(config["AssetRedirectHosts"] as? [String] ?? []),
            helperName:"VerqodHelper.app",helperExecutable:"VerqodHelper",helperIdentifier:try text("HelperIdentifier"),
            metadataOrigin:try text("MetadataOrigin"))
        return VerqodHostClient(configuration:configValue)
    }

    func startAutomaticChecks() {
        // A stale marker is a recovery blocker. Never clear it because a
        // journal phase merely looks terminal: it is not authenticated.
        if !CommandLine.arguments.contains("--verqod-ready-socket"), interlock.status() != .clear {
            showRecoveryWarning()
        }
        guard !DevMode.isOn else{return}
        Task { try? await Task.sleep(nanoseconds:10_000_000_000);await check(manualRequest:false) }
        timer?.invalidate()
        timer=Timer.scheduledTimer(withTimeInterval:24*60*60,repeats:true){_ in
            Task { @MainActor in await KeynodUpdateController.shared.check(manualRequest:false) }
        }
    }

    /// An unhealthy candidate stays alive while the exact verified helper
    /// observes its LaunchServices identity and sends a challenge. It returns
    /// refusal, NEVER a readiness echo, waits for bounded acknowledgement,
    /// then exits so the helper can observe the actual stopped app.
    func refuseFailedCandidateStartup() {
        Task { @MainActor in await refuseAndExit() }
    }

    private func refuseAndExit() async -> Never {
        do {
            guard let client=try await Task.detached(operation:{try Self.configuredClient()}).value
                else{throw UpdateError.invalidConfiguration}
            try await VerqodCandidateStartup.refuseAfterFailedStartup(configuration:client.configuration)
        }catch{
            // Missing/invalid config cannot authenticate a helper. Remain
            // briefly live for OS observation, then exit with no readiness or
            // invented receipt. The helper must preserve unknown outcomes.
            try? await Task.sleep(nanoseconds:3_000_000_000)
        }
        exit(1)
    }

    /// Candidate admission stays sealed until the exact helper terminal
    /// result clears the durable marker. Check healthy protected vault and
    /// CLI continuity, signed nested helper and its LIVE DPK checkpoint
    /// before ever reporting success.
    func reportStartupIfHealthy(ticket:UpdateAdmissionGate.Drain,onReady:@escaping @MainActor ()->Void,
                                onRecovery:@escaping @MainActor ()->Void) {
        Task { @MainActor in
            let client:VerqodHostClient
            do {
                guard Store.shared.healthyProtectedContinuity,CLIServer.shared.healthyProtectedContinuity,
                      let verified=try await Task.detached(operation:{try Self.configuredClient()}).value,
                      try await checkpointStatus(verified) == .ready,
                      Store.shared.healthyProtectedContinuity,CLIServer.shared.healthyProtectedContinuity,
                      case .pending=interlock.status(),interlock.helperIsActive()
                else{await refuseAndExit()}
                client=verified
            }catch{await refuseAndExit()}
            do {
                try await VerqodCandidateStartup.reportAfterSuccessfulStartup()
                let deadline=DispatchTime.now().uptimeNanoseconds+30_000_000_000
                while DispatchTime.now().uptimeNanoseconds<deadline {
                    if interlock.status() == .clear {
                        guard CLIServer.shared.updateAdmission.cancel(ticket) else{break}
                        Store.shared.updateInProgress=false
                        onReady()
                        return
                    }
                    if !interlock.helperIsActive(){break}
                    try await Task.sleep(nanoseconds:100_000_000)
                }
            }catch{
                // A successful readiness exchange might already have been
                // consumed. Never send a contradictory failure proof after it.
            }
            showRecoveryWarning(requireRestart:true)
            onRecovery()
        }
    }

    /// Manual launch with an unfinished durable marker remains recovery-only.
    /// No vault mutation/export, no new protected key, no automatic cleanup.
    func activateManualRecovery() {
        recoveryOnlyMode=true
        showRecoveryWarning(requireRestart:true)
        let marker=interlock
        let status=marker.status()
        let recoverable:Bool
        switch status {
        case .pending:recoverable=true
        case .unavailable:recoverable=marker.canClaimMalformedRecovery()
        case .clear:recoverable=false
        }
        if recoverable,!marker.helperIsActive(),
           Store.shared.healthyProtectedContinuity,CLIServer.shared.healthyProtectedContinuity {
            recoveryCanVerify=true
            statusMessage=status == .unavailable
                ? "The unfinished update left a truncated or damaged private marker. Explicit verification of this exact file and the installed official updater-enabled release is required. No historical transaction will be guessed."
                : "The previous update was not confirmed complete. Verify the installed official updater-enabled release to clear its recovery lock. Vault requests remain paused until a manual restart."
        }else {
            recoveryCanVerify=false
            statusMessage="Recovery is blocked: the exact pending marker, healthy sealed vault metadata, existing protected keys or helper inactivity could not be established. No file or checkpoint has been reset. Quit and resolve the problem with the official signed release or support."
        }
    }

    /// Replaces the "requests remain paused" recovery text, which stops being
    /// true once the vault is open.
    static let vaultOpenUpdateUnfinished="Your vault is open. The last update was not confirmed complete, so updates stay off. To finish it, quit and reopen Keynod."

    /// Set by the app delegate when it seals admission for recovery.
    var openVaultFromRecovery:(@MainActor (UpdateLaunchInterlock.Lease)->Bool)?

    /// An unfinished update must not keep people from their own secrets. The
    /// existing protected keys and sealed vault must verify, no helper may be
    /// running, and macOS must approve. The marker stays, so updates remain
    /// off and the next launch returns to recovery.
    func openVaultWithoutFinishingUpdate() async {
        guard recoveryOnlyMode,recoveryCanVerify,!busy,!recoveryCompleted,let open=openVaultFromRecovery,
              Store.shared.healthyProtectedContinuity,CLIServer.shared.healthyProtectedContinuity else{return}
        busy=true;recoveryBusy=true
        defer{busy=false;recoveryBusy=false}
        VaultSession.shared.lock()
        do {
            _=try await VaultSession.shared.unlock(reason:"open your vault without finishing the interrupted update")
            let lease=try interlock.claimVaultAccess()
            guard Store.shared.healthyProtectedContinuity,CLIServer.shared.healthyProtectedContinuity,
                  open(lease) else{throw UpdateError.invalidTransition}
            recoveryCanVerify=false
            openVaultFromRecovery=nil
            statusMessage=Self.vaultOpenUpdateUnfinished
        }catch{
            VaultSession.shared.lock()
            statusMessage="The vault was not opened. Approve the macOS prompt to open it, and make sure no update is still running."
        }
    }

    func verifyManualRecovery() async {
        guard recoveryOnlyMode,recoveryCanVerify,!busy,!recoveryCompleted,
              !interlock.helperIsActive(),
              Store.shared.healthyProtectedContinuity,CLIServer.shared.healthyProtectedContinuity
            else{return}
        let status=interlock.status()
        guard status != .clear else{return}
        busy=true;recoveryBusy=true
        defer{busy=false;recoveryBusy=false}
        guard await present("Verify this installation and clear the recovery lock?",
            "Continue only after manually installing the current official updater-enabled signed Keynod release. The exact helper checks its notarized build, matching signed release evidence and existing protected update floor, then asks for fresh macOS authentication. A damaged regular marker requires a distinct verification of its exact inode and digest, not a guessed transaction. Nothing installs, resets protected state, or opens the vault. If verification cannot be established, the recovery lock stays in place.",
            primary:"Verify & Clear Recovery Lock",secondary:"Later") else{return}
        do {
            let marker=interlock
            switch status {
            case .pending(let transaction):
                let claim=try await Task.detached(operation:{try marker.claimRecovery(transaction:transaction)}).value
                defer{withExtendedLifetime(claim){}}
                let client=try await recoveryClient()
                let evidence=try await client.fetchCheckpointEvidence()
                try await client.confirmManualRecovery(transaction:transaction,evidence:evidence)
                try await recheckRecovery(client)
                guard try await Task.detached(operation:{try marker.finishRecovery(claim)}).value else{throw UpdateError.invalidTransition}
            case .unavailable:
                let claim=try await Task.detached(operation:{try marker.claimMalformedRecovery()}).value
                defer{withExtendedLifetime(claim){}}
                let client=try await recoveryClient()
                let evidence=try await client.fetchCheckpointEvidence()
                try await client.confirmMalformedMarkerRecovery(caseID:claim.caseID,markerDigest:claim.markerDigest,evidence:evidence)
                try await recheckRecovery(client)
                guard try await Task.detached(operation:{try marker.finishMalformedRecovery(claim)}).value else{throw UpdateError.invalidTransition}
            case .clear:throw UpdateError.invalidTransition
            }
            // The gate stays sealed in this process. Restart from the verified
            // installation before admitting normal CLI or vault requests.
            recoveryCanVerify=false
            recoveryCompleted=true
            statusMessage="Recovery verification succeeded and this exact lock was cleared. Quit Keynod and reopen it normally. No update was installed and protected history was not changed."
        }catch{
            statusMessage="Recovery could not be confirmed. The vault stays blocked. Use the current official updater-enabled signed recovery installer and matching published release; the manual-only DMG has no pinned helper and cannot clear this protected lock."
        }
    }

    private func recoveryClient()async throws->VerqodHostClient {
        guard Store.shared.healthyProtectedContinuity,CLIServer.shared.healthyProtectedContinuity,
              let client=try await Task.detached(operation:{try Self.configuredClient()}).value,
              try await checkpointStatus(client) == .ready else{throw UpdateError.checkpointUnavailable}
        statusMessage="Verifying the official release, protected update state and exact recovery marker. macOS will request your approval."
        return client
    }
    private func recheckRecovery(_ client:VerqodHostClient)async throws {
        guard try await checkpointStatus(client) == .ready,
              Store.shared.healthyProtectedContinuity,CLIServer.shared.healthyProtectedContinuity
            else{throw UpdateError.checkpointUnavailable}
    }

    func check(manualRequest:Bool=true) async {
        guard !recoveryOnlyMode else{
            if manualRequest,!busy{await manualDownload(Self.vaultOpenUpdateUnfinished)}
            return
        }
        guard manualRequest || UserDefaults.standard.object(forKey:Prefs.Key.automaticUpdateChecks) as? Bool != false else{return}
        guard !busy else{return}
        guard !recoveryBlocked,interlock.status() == .clear else{
            showRecoveryWarning(requireRestart:Store.shared.updateInProgress)
            if manualRequest{await manualDownload("A previous update has not been confirmed complete. Automatic replacement is disabled.")}
            return
        }
        busy=true;defer{busy=false}
        do {
            guard let client=try await Task.detached(operation:{try Self.configuredClient()}).value else{
                if manualRequest{await manualDownload("Automatic updates are not configured in this build.")}
                return
            }
            guard Store.shared.mayPrepareUpdate, CLIServer.shared.healthyForUpdate else {
                statusMessage="Updates unavailable until the vault metadata and protected CLI channel are healthy."
                if manualRequest{await manualDownload(statusMessage!)}
                return
            }
            guard try await checkpointReady(client,allowExplicitAction:manualRequest) else {
                if manualRequest{await manualDownload(statusMessage ?? "Update protection is unavailable.")}
                return
            }
            switch try await client.check(){
            case .available(let offer):
                recordSuccessfulCheck()
                availableVersion=offer.version
                statusMessage="Keynod \(offer.version) is available. Choose Check for Updates to review it."
                // A daily background check updates the menu/popover only.
                // It neither opens a modal window nor closes CLI admission.
                guard manualRequest else{return}
                guard await present("Keynod \(offer.version) is available",
                    "A signed update is available. Download, verify, finish active requests, and restart Keynod?",
                    primary:"Install & Restart",secondary:"Later")
                else{return}
                let task=Task { @MainActor in await self.install(client,offer:offer) }
                installTask=task
                await task.value
                installTask=nil
                if installPhase != .released {installPhase = .idle}
            case .upToDate,.noInstallableUpdate:
                recordSuccessfulCheck()
                availableVersion=nil;statusMessage="No newer installable release was found."
                if manualRequest{_ = await present("You're up to date",statusMessage!,primary:"OK")}
            case .requiresNewerOS(let minimum):
                recordSuccessfulCheck()
                availableVersion=nil;statusMessage="The update requires macOS \(minimum) or newer."
                if manualRequest{await manualDownload(statusMessage!)}
            }
        }catch{
            statusMessage="Couldn't check for updates. Automatic replacement was not authorized."
            if manualRequest{await manualDownload(statusMessage!)}
        }
    }

    private func recordSuccessfulCheck() {
        let now=Date()
        lastSuccessfulCheck=now
        UserDefaults.standard.set(now,forKey:Prefs.Key.lastSuccessfulUpdateCheck)
    }

    /// The host cannot inspect the dedicated helper DPK group. Use a
    /// read-only command on the exact signed nested helper, before payload
    /// download. Never bootstrap or reset missing state automatically.
    private func checkpointStatus(_ client:VerqodHostClient) async throws -> VerqodCheckpointStatus {
        let result=try await Task.detached {()throws->Int32 in
            let helper=try client.verifiedHelperExecutable()
            let p=Process()
            p.executableURL=helper
            p.arguments=["--checkpoint-status"]
            p.environment=["PATH":"/usr/bin:/bin","LC_ALL":"C"]
            p.standardInput=FileHandle.nullDevice
            p.standardOutput=FileHandle.nullDevice
            p.standardError=FileHandle.nullDevice
            let done=DispatchSemaphore(value:0)
            p.terminationHandler={_ in done.signal()}
            try p.run()
            guard done.wait(timeout:.now()+15) == .success else {
                if p.isRunning {p.terminate()}
                throw UpdateError.checkpointUnavailable
            }
            guard p.terminationReason == .exit else{throw UpdateError.checkpointUnavailable}
            return p.terminationStatus
        }.value
        switch result {
        case 0:return .ready
        case 10:return .unprovisioned
        case 11:return .repairRequired
        default:return .unavailable
        }
    }

    private func checkpointReady(_ client:VerqodHostClient,allowExplicitAction:Bool=false) async throws -> Bool {
        let status=try await checkpointStatus(client)
        checkpointNeedsRepair=status == .repairRequired
        switch status {
        case .ready:return true
        case .unprovisioned:
            statusMessage="Update protection is not initialized. Choose Check for Updates for explicit first-install setup."
            // Paired absence is NOT proof that this is a first installation.
            // The human must explicitly confirm this intent, then authenticate
            // within the exact pinned helper's distinct control protocol.
            guard allowExplicitAction,await present("Set up update protection?",
                "Continue only if this is the first time this Mac has used Keynod's protected updater. Do not use this to recover deleted or lost update history. If you've previously set it up, choose Later and use the official signed release. macOS will ask you to authenticate.",
                primary:"First-time setup",secondary:"Later") else{return false}
            return await performCheckpointOperation(.provision,client:client)
        case .repairRequired:
            statusMessage="Protected update state needs verified repair. No checkpoint has been reset."
            guard allowExplicitAction,await present("Repair update verification?",
                "Restore matching signed release evidence while preserving the existing protected checkpoint. This does not reset update history. If you know first-time setup was interrupted, use Resume Initial Setup in Settings instead. macOS will ask you to authenticate.",
                primary:"Repair protected state",secondary:"Later") else{return false}
            return await performCheckpointOperation(.repairEvidence,client:client)
        case .unavailable:
            statusMessage="Protected update state is unavailable. Automatic updates are disabled; no state was reset."
            return false
        }
    }

    func resumeInitialSetup() async {
        guard !busy,!recoveryBlocked,interlock.status() == .clear else{return}
        busy=true;defer{busy=false}
        do {
            guard let client=try await Task.detached(operation:{try Self.configuredClient()}).value,
                  try await checkpointStatus(client) == .repairRequired,
                  Store.shared.mayPrepareUpdate,CLIServer.shared.healthyForUpdate else{
                await manualDownload("No safely resumable setup was established. No state has been reset.");return
            }
            guard await present("Resume interrupted first-time setup?",
                "Only choose this if initial protected updater setup was interrupted. The signed helper must verify the exact existing checkpoint and signed authorization and ask for fresh macOS authentication. No history is reset.",
                primary:"Resume initial setup",secondary:"Later") else{return}
            if await performCheckpointOperation(.resumeProvisioning,client:client) {
                _=await present("Update protection ready","Choose Check for Updates to review a release.",primary:"OK")
            }else{
                await manualDownload(statusMessage ?? "Setup could not be resumed.")
            }
        }catch{await manualDownload("Setup could not be verified. No checkpoint was reset.")}
    }

    /// Called only after explicit UI consent. Verqod authenticates the exact
    /// helper and running host, operation and signed evidence, then requests
    /// independent macOS authentication inside the helper. No direct
    /// provisioning or repair command is available to another process.
    private func performCheckpointOperation(_ operation:VerqodCheckpointOperation,client:VerqodHostClient) async -> Bool {
        do {
            let evidence=try await client.fetchCheckpointEvidence(for:operation)
            guard try await client.performCheckpointOperation(operation,evidence:evidence) == .ready,
                  try await checkpointStatus(client) == .ready else{throw UpdateError.checkpointUnavailable}
            checkpointNeedsRepair=false
            statusMessage="Protected update verification is ready."
            return true
        }catch{
            statusMessage="Protected update operation was declined or could not be confirmed. Use the official signed release; no checkpoint reset is permitted."
            return false
        }
    }

    private func install(_ client:VerqodHostClient,offer:VerqodUpdateOffer) async {
        switch client.preflight(){
        case .manual(_,let reason):await manualDownload("Automatic replacement is unavailable (\(reason)).");return
        case .automaticEligible:break
        }
        let gate=CLIServer.shared.updateAdmission
        let transaction=UUID()
        installPhase = .downloading
        statusMessage="Preparing and checking the signed update. You can cancel before the authorized replacement."
        do {
            try Task.checkCancellation()
            guard Store.shared.mayPrepareUpdate,CLIServer.shared.healthyForUpdate,
                  try await checkpointReady(client) else {
                await manualDownload(statusMessage ?? "The vault or protected update state is unavailable.");return
            }
            // New empty vaults can persist their initial sealed metadata only
            // after explicit user install intent. No payload download until
            // the same metadata/CLI health criteria used at startup hold.
            if !Store.shared.healthyForUpdate {
                guard Store.shared.saveNow(),Store.shared.healthyForUpdate else{
                    await manualDownload("The vault metadata is not safely sealed. No update payload was downloaded.");return
                }
            }
            let prepared=try await client.prepare(offer)
            try Task.checkCancellation()
            guard Store.shared.mayPrepareUpdate,CLIServer.shared.healthyForUpdate else{
                await manualDownload("The vault or protected CLI channel changed while preparing the update.");return
            }
            guard try interlock.begin(transaction:transaction) else{
                await manualDownload("Another update is pending. No replacement was authorized.");return
            }
            Store.shared.updateInProgress=true
            installPhase = .draining
            statusMessage="Finishing active requests. New vault changes are paused. Cancel Update will wait for safe cleanup."
            guard let ticket=await gate.drain(timeoutMilliseconds:15_000) else{
                await recoverAborted(transaction,gate:gate)
                if !Task.isCancelled {await manualDownload("Active requests haven't finished. The update was postponed.")}
                return
            }
            if Task.isCancelled {
                _=gate.cancel(ticket);await recoverAborted(transaction,gate:gate);return
            }
            guard Store.shared.saveNow(),Store.shared.healthyProtectedContinuity,CLIServer.shared.healthyProtectedContinuity else{
                _=gate.cancel(ticket)
                await recoverAborted(transaction,gate:gate)
                await manualDownload("Keynod couldn't safely save and re-verify the vault metadata.");return
            }
            VaultSession.shared.lock()
            installPhase = .staging
            statusMessage="Verifying the exact helper and staged replacement. You can cancel; Keynod must wait for proof the owned helper stopped."
            do {
                let handoff=try await Task.detached{try client.start(prepared,gate:gate,drain:ticket,transaction:transaction)}.value
                self.handoff=handoff
                if Task.isCancelled {
                    if await Task.detached(operation:{handoff.abortWhileHostAlive()}).value {
                        self.handoff=nil;await recoverAborted(transaction,gate:gate)
                    }else{showRecoveryWarning(requireRestart:true)}
                    return
                }
                try handoff.releaseForHostExit()
                handoffReleased=true
                installPhase = .released
                statusMessage="Replacement authorized; Keynod is restarting."
                // Abort only our exact owned helper while this host still
                // lives. A failed abort must never reopen the sealed gate.
                DispatchQueue.main.asyncAfter(deadline:.now()+5){ [weak self] in
                    guard let self,let pending=self.handoff else{return}
                    Task { @MainActor in
                        if await Task.detached(operation:{pending.abortWhileHostAlive()}).value {
                            self.handoff=nil
                            self.handoffReleased=false
                            await self.recoverAborted(transaction,gate:gate)
                            await self.manualDownload("Keynod is still running. The update was postponed.")
                        }else{
                            self.showRecoveryWarning(requireRestart:true)
                        }
                    }
                }
                NSApp.terminate(nil)
            }catch{
                if let handoff,await Task.detached(operation:{handoff.abortWhileHostAlive()}).value {
                    self.handoff=nil
                    self.handoffReleased=false
                }
                // Library abort proof is responsible for opening an
                // authenticated handoff. Never blindly cancel one here.
                await recoverAborted(transaction,gate:gate)
                if !Task.isCancelled {await manualDownload("Automatic update couldn't start. No new attempt has been authorized.")}
            }
        }catch{
            if case .pending(let active)=interlock.status(),active==transaction {await recoverAborted(transaction,gate:gate)}
            else if Task.isCancelled {statusMessage="Update cancelled before replacement."}
            if !Task.isCancelled {await manualDownload("Update could not be prepared. No replacement was authorized.")}
        }
    }

    /// The gate being open after the library's verified abort and no live
    /// helper prove this still-running host has authorized no replacement.
    private func recoverAborted(_ transaction:UUID,gate:UpdateAdmissionGate) async {
        if let permit=gate.admit(){
            gate.finish(permit)
            let marker=interlock
            if (try? await Task.detached(operation:{()throws->Bool in
                guard !marker.helperIsActive() else{return false}
                return try marker.finish(transaction:transaction)
            }).value)==true {
                Store.shared.updateInProgress=false
                installPhase = .idle
                PhoneLink.shared.publishAwake(until:StayAwake.shared.until)
                statusMessage="Update postponed or cancelled. Keynod is ready."
                return
            }
        }
        showRecoveryWarning(requireRestart:true)
    }

    private func showRecoveryWarning(requireRestart:Bool=false) {
        recoveryBlocked=true
        handoffReleased=false
        installPhase = .idle
        availableVersion=nil
        let detail:String
        switch interlock.status() {
        case .pending(let transaction):
            // Unsigned journal information is advisory, never authority to retry
            // or clear a marker. Keep a recognizable diagnostic for support.
            let phase=VerqodRecoveryStatus.inspect(installedApplication:Bundle.main.bundleURL,transaction:transaction)
            detail=" Unverified journal phase: \(phase)."
        case .clear,.unavailable:detail=""
        }
        statusMessage=(requireRestart
            ? "Update recovery required. Restart Keynod manually; new vault requests remain blocked until restart."
            : "Update recovery required. Automatic updates and automatic CLI launches remain disabled.")+detail
    }

    private func present(_ title:String,_ text:String,primary:String,secondary:String?=nil) async -> Bool {
        guard let app=NSApp.delegate as? AppDelegate else{return false}
        return await app.presentUpdateAlert(title:title,text:text,primary:primary,secondary:secondary)
    }

    private func manualDownload(_ reason:String) async {
        if statusMessage==nil || !recoveryBlocked {statusMessage=reason}
        if await present("Download from GitHub",reason+" Use the official signed release.",
            primary:"Open Releases",secondary:"Later"){NSWorkspace.shared.open(manual)}
    }
}
