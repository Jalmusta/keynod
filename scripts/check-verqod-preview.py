#!/usr/bin/env python3
"""Validate unsigned actual host/helper build products, never launch or sign them."""
import argparse
import base64
import os
import re
import pathlib
import plistlib
import subprocess
import tempfile
import sys

ROOT=pathlib.Path(__file__).resolve().parents[1]
STAGE=ROOT/"scripts/stage-verqod.py"
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("host",type=pathlib.Path)
    p.add_argument("helper",type=pathlib.Path)
    p.add_argument("--verqod-package",type=pathlib.Path,default=ROOT.parent/"Verqod",help="exact locked sibling source for production-library parser test")
    p.add_argument("--require-locked",action="store_true",help="verify existing Verqod source against private/public immutable lock; never fetch here")
    a=p.parse_args()
    if a.require_locked:
        if not a.verqod_package.is_dir() or a.verqod_package.is_symlink():
            raise SystemExit("resolve exact locked dependency before preview smoke")
        subprocess.run([sys.executable,str(ROOT/"scripts/resolve-verqod.py"),"--locked",
                        "--destination",str(a.verqod_package)],check=True)
    def read(bundle):
        return plistlib.loads((bundle/"Contents/Info.plist").read_bytes())
    host=read(a.host); helper=read(a.helper)
    # This public key is a deterministic SYNTHETIC fixture only. No
    # production authority or certificate is used; never ship this config.
    team="ABCDE12345"
    ident=team+"."+host["CFBundleIdentifier"]
    cfg={"TeamID":team,"HostBundleIdentifier":host["CFBundleIdentifier"],
         "HostVersion":host["CFBundleShortVersionString"],"HostBuild":int(host["CFBundleVersion"]),
         "HostExecutable":"Keynod","HelperIdentifier":helper["CFBundleIdentifier"],
         "RootPublicKey":base64.b64encode(bytes(range(32))).decode(),
         "HostEntitlements":{"com.apple.application-identifier":ident,"keychain-access-groups":[ident]},
         "MinimumEpoch":1,"MinimumSequence":1,"MinimumLaunchableBuild":int(host["CFBundleVersion"]),
         "ReleaseBase":"https://github.com/OnurrUgur/keynod/releases/download/","AssetPrefix":"Keynod-arm64-",
         "MetadataOrigin":"https://metadata.example.invalid",
         "AuthorizationURL":"https://metadata.example.invalid/keynod/stable/authorization.json",
         "ManifestURL":"https://metadata.example.invalid/keynod/stable/manifest.json",
         "AssetRedirectHosts":["release-assets.githubusercontent.com"]}
    with tempfile.TemporaryDirectory(prefix="keynod-unsigned-layout-") as work:
        dir=pathlib.Path(work)
        config=dir/"SYNTHETIC-public-config.plist";config.write_bytes(plistlib.dumps(cfg))
        out=dir/"Keynod.app"
        subprocess.run([sys.executable,str(STAGE),"stage","--host",str(a.host),"--helper",str(a.helper),
                        "--output",str(out),"--config",str(config)],check=True)
        subprocess.run([sys.executable,str(STAGE),"inspect-preview",str(out)],check=True)
        archive=dir/"synthetic-preview.aar"
        subprocess.run(["/usr/bin/aa","archive","-D",str(out),"-a","raw","-exclude-field","all",
                        "-include-field","mod,dat","-o",str(archive)],check=True)
        size=archive.stat().st_size
        if not 0<size<=64*1024*1024:
            raise SystemExit("synthetic archive exceeds the 64MiB delivery cap")
        unpack=dir/"extracted";unpack.mkdir()
        subprocess.run(["/usr/bin/aa","extract","-i",str(archive),"-d",str(unpack)],check=True)
        subprocess.run([sys.executable,str(STAGE),"inspect-preview",str(unpack/"Keynod.app")],check=True)
        # Build a distinct malformed archive with an unauthorized UID field.
        # The parser test re-authenticates those bytes with an ephemeral key;
        # a hash mismatch alone is not the security assertion.
        extra=dir/"synthetic-extra-field.aar"
        subprocess.run(["/usr/bin/aa","archive","-D",str(out),"-a","raw","-exclude-field","all",
                        "-include-field","mod,dat,uid","-o",str(extra)],check=True)
        if not 0<extra.stat().st_size<=64*1024*1024:
            raise SystemExit("synthetic extra-field archive exceeds the test cap")
        # Verify the very same Python/aa-produced bytes with the actual Swift
        # Verqod parser, not only Apple's aa extract. The library test uses
        # ephemeral fixture signing material and compares every entry's
        # paths/bytes/modes to this exact staged app, without launching it.
        env={key:value for key,value in os.environ.items() if key in
             {"PATH","HOME","TMPDIR","DEVELOPER_DIR","LANG","LC_ALL","SDKROOT"}}
        env.update({"VERQOD_TEST_PACKAGED_AAR":str(archive),"VERQOD_TEST_PACKAGED_APP":str(out),
                    "VERQOD_TEST_PACKAGED_EXTRA_FIELD_AAR":str(extra)})
        proof=subprocess.run(["swift","test","--package-path",str(a.verqod_package),
                              "--scratch-path",str(dir/"swift-test"),"--filter","PackagingArchiveTests"],
                             env=env,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        print(proof.stdout,end="")
        if proof.returncode!=0 or not re.search(r"Test Suite 'PackagingArchiveTests' passed",proof.stdout) \
                or not re.search(r"Executed 1 test, with 0 failures",proof.stdout) \
                or re.search(r"skipped",proof.stdout,re.IGNORECASE):
            raise SystemExit("actual Verqod parser test missing, skipped or failed")
        # Signature pinning must fail on the unsigned helper.
        result=subprocess.run([sys.executable,str(STAGE),"seal-pin",str(out)],capture_output=True)
        if result.returncode==0:
            raise SystemExit("unsigned helper unexpectedly accepted")
        print(f"Actual unsigned build layout, raw AAR and Verqod parser byte/mode roundtrip: {size} bytes. No signature or production authorization proof.")
if __name__=="__main__": main()
