import Foundation
import CoreFoundation
import Darwin
import Security
import Verqod

/// Separate nested hardened helper app. Sealed config is supplied at authorized
/// release packaging time; this development target does not ship public keys,
/// production profiles, or an automatically provisioned anchor.
@main
struct KeynodVerqodHelperMain {
    @MainActor static func main() async {
        do {
            let config=try configuration()
            guard let home=getpwuid(getuid()).flatMap({$0.pointee.pw_dir.map{String(cString:$0)}}) else{throw UpdateError.invalidConfiguration}
            let directory=URL(fileURLWithPath:home).appendingPathComponent("Library/Application Support/Verqod",isDirectory:true)
                .appendingPathComponent(config.hostPolicy.bundleID,isDirectory:true).appendingPathComponent("Anchor",isDirectory:true)
            // Read-only status before download. Never provision or repair
            // from arbitrary CLI arguments.
            if CommandLine.arguments.count==2,CommandLine.arguments[1]=="--checkpoint-status" {
                switch VerqodHelperRuntime.checkpointStatus(configuration:config,anchorDirectory:directory) {
                case .ready:exit(0)
                case .unprovisioned:exit(10)
                case .repairRequired:exit(11)
                case .unavailable:exit(78)
                }
            }
            // The control runtime accepts only a fresh, authenticated exact
            // pinned host/child exchange and independent local approval. No
            // mutable anchor operation is directly exposed by argv.
            if CommandLine.arguments.count==6,CommandLine.arguments[2]=="--verqod-checkpoint-control" {
                exit(await VerqodHelperRuntime.runCheckpointControl(configuration:config,anchorDirectory:directory,
                                                                     arguments:CommandLine.arguments))
            }
            guard CommandLine.arguments.count==4,let transaction=UUID(uuidString:CommandLine.arguments[2]) else{exit(78)}
            let vault = URL(fileURLWithPath:home).appendingPathComponent("Library/Application Support/Keynod",isDirectory:true)
            let marker = UpdateLaunchInterlock(directory:vault)
            let lease=try marker.claimHelper(transaction:transaction)
            let result=await VerqodHelperRuntime.run(configuration:config,anchorDirectory:directory)
            withExtendedLifetime(lease) {}
            switch result {
            case .committed,.restoredPrior:
                // Only the exact authenticated successful library outcome
                // can clear the corresponding host's coordination marker.
                guard (try? marker.finish(transaction:transaction))==true else {
                    NSLog("%@","Keynod replacement completed but its recovery marker could not be cleared. Manual verification is required.")
                    exit(74)
                }
                withExtendedLifetime(lease) {}
                exit(0)
            case .refusedBeforeInstall:exit(78)
            case .needsRecovery:
                NSLog("%@","Keynod update outcome requires explicit recovery. The pending marker was retained.")
                exit(74)
            }
        }catch{exit(78)}
    }
    static func configuration()throws->VerqodConfiguration {
        var selfCode:SecCode?,staticCode:SecStaticCode?,info:CFDictionary?
        guard SecCodeCopySelf([], &selfCode)==errSecSuccess,let selfCode,
              SecCodeCheckValidity(selfCode,[],nil)==errSecSuccess,
              SecCodeCopyStaticCode(selfCode,[],&staticCode)==errSecSuccess,let staticCode,
              SecCodeCopySigningInformation(staticCode,SecCSFlags(rawValue:kSecCSSigningInformation),&info)==errSecSuccess,
              let values=info as? [String:Any],let plist=values[kSecCodeInfoPList as String] as? [String:Any],
              let config=plist["VerqodConfiguration"] as? [String:Any] else{throw UpdateError.unsupportedBuild}
        func text(_ name:String)throws->String{
            guard let value=config[name] as? String,!value.isEmpty else{throw UpdateError.invalidConfiguration};return value
        }
        func integer(_ name:String)throws->UInt64{
            guard let value=config[name] as? UInt64,value>0 else{throw UpdateError.invalidConfiguration};return value
        }
        guard let root=Data(base64Encoded:try text("RootPublicKey")),
              let raw=config["HostEntitlements"] as? [String:Any] else{throw UpdateError.invalidConfiguration}
        var entitlements:[String:BundleEntitlementValue]=[:]
        for (key,value) in raw{
            if let text=value as? String{entitlements[key] = .text(text)}
            else if let texts=value as? [String]{entitlements[key] = .texts(texts)}
            else if let number=value as? NSNumber,CFGetTypeID(number)==CFBooleanGetTypeID(){entitlements[key] = .flag(number.boolValue)}
            else{throw UpdateError.invalidConfiguration}
        }
        let host=try ApplicationBundlePolicy(teamID:text("TeamID"),bundleID:text("HostBundleIdentifier"),version:text("HostVersion"),
            build:integer("HostBuild"),executable:text("HostExecutable"),entitlements:entitlements)
        let os=ProcessInfo.processInfo.operatingSystemVersion
        return try VerqodConfiguration(hostPolicy:host,officialBuild:true,rootPublicKey:root,minimumEpoch:integer("MinimumEpoch"),
            minimumSequence:integer("MinimumSequence"),minimumLaunchableBuild:integer("MinimumLaunchableBuild"),
            runningOS:"\(os.majorVersion).\(os.minorVersion).\(os.patchVersion)",releaseBase:text("ReleaseBase"),assetPrefix:text("AssetPrefix"),
            maximumAssetBytes:64*1024*1024,authorizationEndpoint:text("AuthorizationURL"),manifestEndpoint:text("ManifestURL"),
            manualReleaseURL:"https://github.com/OnurrUgur/keynod/releases",redirectHosts:Set(config["AssetRedirectHosts"] as? [String] ?? []),
            helperName:"VerqodHelper.app",helperExecutable:"VerqodHelper",helperIdentifier:text("HelperIdentifier"),
            metadataOrigin:text("MetadataOrigin"))
    }
}
