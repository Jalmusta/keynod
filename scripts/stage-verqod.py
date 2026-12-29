#!/usr/bin/env python3
"""Stage an arm64 Keynod updater candidate, then verify its separately signed helper.

Never signs or accesses credentials. The release driver signs the helper, calls
seal-pin, signs the outer host, verifies and notarizes the exact result. The
inspect-preview path is strictly structural; it isn't a code-signing check.
"""
import argparse
import hashlib
import pathlib
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from itertools import chain
from verqod_feed import validate_metadata_config, canonical_public_key

HELPER = pathlib.Path("Contents/Helpers/VerqodHelper.app")
PLIST = pathlib.Path("Contents/Info.plist")
PIN = "NativeUpdaterHelperCodeID"
CONFIG = "VerqodConfiguration"
MAX_BYTES = 64*1024*1024
MAX_ENTRIES = 1024
HEX = re.compile(r"[0-9a-f]{40}")
PART = re.compile(r"[A-Za-z0-9 _.\-]{1,128}")
TEAM = re.compile(r"[A-Z0-9]{10}")
BUNDLE_ID = re.compile(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
REQUIRED = {
    "TeamID","HostBundleIdentifier","HostVersion","HostBuild","HostExecutable",
    "HelperIdentifier","RootPublicKey","HostEntitlements","MinimumEpoch",
    "MinimumSequence","MinimumLaunchableBuild","ReleaseBase","AssetPrefix",
    "MetadataOrigin","AuthorizationURL","ManifestURL","AssetRedirectHosts"
}
ENTITLEMENTS = {"com.apple.application-identifier","com.apple.developer.team-identifier","keychain-access-groups"}

def require(condition, message):
    if not condition:
        raise ValueError(message)

def run(*argv):
    result=subprocess.run(argv,check=True,capture_output=True)
    return result.stdout

def plist(path):
    require(path.is_file() and not path.is_symlink(),"missing or unsafe plist")
    value=plistlib.loads(path.read_bytes())
    require(isinstance(value,dict),"expected plist dictionary")
    return value

def write_plist(path,data):
    path.write_bytes(plistlib.dumps(data,fmt=plistlib.FMT_XML))

def safe_bundle(root,name):
    require(root.is_dir() and not root.is_symlink(),"bundle missing or symbolic link")
    contents=root/"Contents"; macos=contents/"MacOS"
    require(contents.is_dir() and not contents.is_symlink() and macos.is_dir() and not macos.is_symlink(),"unsafe bundle layout")
    data=plist(root/PLIST)
    require(data.get("CFBundlePackageType")=="APPL" and data.get("CFBundleExecutable")==name,
            f"wrong bundle package type or executable: {name}")
    executable=macos/name
    require(executable.is_file() and not executable.is_symlink() and executable.stat().st_nlink==1,"unsafe main executable")
    require({p.name for p in macos.iterdir()}=={name},"unexpected executable directory entries")
    # Match Verqod's current native-thin policy. lipo confirms the binary is
    # readable; the magic/cpu/filetype guards reject universal and arm64e-only.
    with executable.open("rb") as handle: header=handle.read(32)
    require(len(header)==32 and header[:8]==bytes.fromhex("cffaedfe0c000001")
            and header[12:16]==bytes.fromhex("02000000"),"expected native thin arm64 executable")
    require(run("/usr/bin/lipo","-archs",str(executable)).decode().strip()=="arm64","only thin arm64 is supported")
    return data

def entitlements_ok(data,team,bundle_id):
    expected=team+"."+bundle_id
    return (isinstance(data,dict) and set(data)<=ENTITLEMENTS
            and data.get("com.apple.application-identifier")==expected
            and data.get("keychain-access-groups")==[expected]
            and data.get("com.apple.developer.team-identifier",team)==team)

def validate_config(data,host,helper, *, production=False):
    require(isinstance(data,dict) and set(data)==REQUIRED,"configuration fields are missing or unexpected")
    team=data["TeamID"]; host_id=data["HostBundleIdentifier"]; helper_id=data["HelperIdentifier"]
    require(all(isinstance(x,str) for x in (team,host_id,helper_id))
            and TEAM.fullmatch(team) and BUNDLE_ID.fullmatch(host_id) and BUNDLE_ID.fullmatch(helper_id)
            and host_id.endswith(".app") and helper_id==host_id[:-4]+".verqod.helper","distinct host and helper identifiers required")
    require(host.get("CFBundleIdentifier")==host_id and helper.get("CFBundleIdentifier")==helper_id,"bundle identifiers do not match configuration")
    require(data["HostExecutable"]=="Keynod" and data["HostVersion"]==host.get("CFBundleShortVersionString")
            and isinstance(data["HostVersion"],str) and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+",data["HostVersion"])
            and str(data["HostBuild"])==host.get("CFBundleVersion")
            and helper.get("CFBundleVersion")==host.get("CFBundleVersion")
            and helper.get("CFBundleShortVersionString")==host.get("CFBundleShortVersionString"),"bundle version/build mismatch")
    for key in ("HostBuild","MinimumEpoch","MinimumSequence","MinimumLaunchableBuild"):
        require(type(data[key]) is int and 0<data[key]<2**63,f"invalid {key}")
    require(data["MinimumLaunchableBuild"]<=data["HostBuild"],"invalid minimum launchable build")
    canonical_public_key(data["RootPublicKey"])
    require(entitlements_ok(data["HostEntitlements"],team,host_id),"host must have only its own DPK access group and approved Developer ID entitlements")
    validate_metadata_config(data,production=production)

def layout(root,normalize=False):
    """Enforce the updater archive layout/size contract prior to shipping."""
    count=0; total=0;seen=set()
    for item in chain([root],root.rglob("*")):
        rel=item.relative_to(root.parent)
        name=str(rel)
        require(len(name.encode("ascii"))<=512 and len(rel.parts)<=16 and all(PART.fullmatch(p) and p not in {".",".."} and not p.endswith((".", " ")) for p in rel.parts),"unsafe archive path")
        require(name.casefold() not in seen,"case-colliding archive paths")
        seen.add(name.casefold());count+=1
        require(count<=MAX_ENTRIES,"archive entry cap exceeded")
        info=item.lstat()
        if stat.S_ISDIR(info.st_mode):
            mode=0o755
        elif stat.S_ISREG(info.st_mode):
            require(info.st_nlink==1,"hard links are unsupported")
            require(info.st_size<=MAX_BYTES,"single archive file exceeds cap")
            total+=info.st_size
            require(total<=MAX_BYTES,"expanded archive exceeds cap")
            mode=0o755 if info.st_mode&0o111 else 0o644
        else:
            raise ValueError("unsupported symlink or special archive entry")
        if normalize:item.chmod(mode)
        else:require(stat.S_IMODE(info.st_mode)==mode,"unsupported archive entry permissions")
    return count,total

def inspect(root):
    require(root.name=="Keynod.app","archive requires exact Keynod.app root")
    host=safe_bundle(root,"Keynod")
    helper=safe_bundle(root/HELPER,"VerqodHelper")
    config=host.get(CONFIG)
    validate_config(config,host,helper)
    require(helper.get(CONFIG)==config,"helper configuration differs from host")
    require(not (root/HELPER/HELPER).exists(),"nested recursive helper")
    layout(root)
    return host,helper,config

def verify_code(bundle,team,identity,expected_entitlements=None):
    run("/usr/bin/codesign","--verify","--strict","--deep",str(bundle))
    result=subprocess.run(["/usr/bin/codesign","-dv","--verbose=4",str(bundle)],check=True,capture_output=True)
    lines=(result.stdout+result.stderr).decode().splitlines()
    def val(key):
        found=[line[len(key)+1:] for line in lines if line.startswith(key+"=")]
        require(len(found)==1, f"ambiguous or missing code signature {key}")
        return found[0]
    require(val("TeamIdentifier")==team and val("Identifier")==identity,"code-signing team or identifier mismatch")
    require(any(re.fullmatch(r"Authority=Developer ID Application: .*\("+team+r"\)",line) for line in lines),"not Developer ID Application")
    require(any(line.startswith("CodeDirectory ") and "runtime" in line for line in lines),"hardened runtime is off")
    require(bool(val("Timestamp")),"missing secure timestamp")
    pin=val("CDHash")
    require(HEX.fullmatch(pin),"invalid executable CDHash")
    signed=plistlib.loads(run("/usr/bin/codesign","-d","--entitlements","-","--xml",str(bundle)))
    require(entitlements_ok(signed,team,identity),"wrong or widened signing entitlements")
    if expected_entitlements is not None:require(signed==expected_entitlements,"signed host entitlements differ from compiled policy")
    profile=bundle/"Contents/embedded.provisionprofile"
    require(profile.is_file() and not profile.is_symlink(),"missing separate embedded Developer ID profile")
    profile_data=plistlib.loads(run("/usr/bin/security","cms","-D","-i",str(profile)))
    expected=team+"."+identity
    profile_ent=profile_data.get("Entitlements",{})
    require(profile_data.get("ProvisionsAllDevices") is True and profile_data.get("TeamIdentifier")==[team]
            and profile_ent.get("com.apple.application-identifier")==expected
            and expected in profile_ent.get("keychain-access-groups",[]),"embedded profile is not for exact signed application")
    return pin

def stage(a):
    require(not a.output.exists() and not a.output.is_symlink(),"destination already exists")
    require(a.output.name=="Keynod.app","output must be Keynod.app")
    host=safe_bundle(a.host,"Keynod");helper=safe_bundle(a.helper,"VerqodHelper")
    config=plist(a.config);validate_config(config,host,helper,production=a.production)
    require(PIN not in host and CONFIG not in host and CONFIG not in helper,"staging requires fresh bundles")
    # Refuse unsupported entries before copying. Pre-stage modes may be
    # produced by archive/export differently, normalize the private copy only.
    for root in (a.host,a.helper):
        for path in chain([root],root.rglob("*")):
            info=path.lstat()
            require(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode) and info.st_nlink==1,"unsafe input bundle entry")
    require(not (a.host/HELPER).exists(),"host already contains helper")
    with tempfile.TemporaryDirectory(prefix=".verqod-stage-",dir=a.output.parent) as work:
        out=pathlib.Path(work)/"Keynod.app"
        shutil.copytree(a.host,out)
        nested=out/HELPER;nested.parent.mkdir(parents=True,exist_ok=True)
        shutil.copytree(a.helper,nested)
        host[CONFIG]=config;helper[CONFIG]=config
        write_plist(out/PLIST,host);write_plist(nested/PLIST,helper)
        layout(out,normalize=True)
        inspect(out)
        require(not a.output.exists() and not a.output.is_symlink(),"destination appeared during staging")
        out.rename(a.output)
    print("Staged native arm64 preview; NOT signed, NOT notarized, no helper pin yet")

def verify(root):
    host,helper,c=inspect(root);pinned=host.get(PIN)
    validate_metadata_config(c,production=True)
    require(isinstance(pinned,str) and HEX.fullmatch(pinned),"missing sealed host helper pin")
    observed=verify_code(root/HELPER,c["TeamID"],c["HelperIdentifier"])
    require(observed==pinned,"signed helper CDHash does not match sealed host pin")
    host_hash=verify_code(root,c["TeamID"],c["HostBundleIdentifier"],c["HostEntitlements"])
    print("Exact signed host/helper profile, architecture, entitlements and sealed CDHash verified (not a notarization verdict)")
    return host_hash,observed

def require_notarized_source(output):
    sources=[line for line in output.splitlines() if line.startswith("source=")]
    require(sources==["source=Notarized Developer ID"],"Gatekeeper did not report exact Notarized Developer ID source")

def assess(tool,*arguments):
    # Match the runtime's fixed tools, 30-second timeout, no user env/credentials,
    # and exact source string. This is a packaging check, not runtime authorization.
    require(tool in {"/usr/bin/syspolicy_check","/usr/sbin/spctl"},"unsupported assessment executable")
    result=subprocess.run([tool,*arguments],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT,timeout=30,
                          env={"PATH":"/usr/bin:/usr/sbin:/bin:/sbin","LC_ALL":"C","LANG":"C"})
    require(result.returncode==0 and len(result.stdout)<=64*1024,"native distribution assessment refused")
    return result.stdout.decode("utf-8")

def verify_distribution(root):
    before=verify(root)
    assess("/usr/bin/syspolicy_check","distribution",str(root))
    require_notarized_source(assess("/usr/sbin/spctl","--assess","--type","execute","-vv",str(root)))
    run("/usr/bin/xcrun","stapler","validate","-q",str(root))
    require(verify(root)==before,"signed executable identity changed during distribution assessment")
    print("Native distribution, exact Gatekeeper source, stapled ticket and unchanged signed identities verified")

def content_snapshot(root):
    layout(root)
    result={}
    for path in chain([root],root.rglob("*")):
        info=path.lstat()
        name=str(path.relative_to(root))
        if stat.S_ISDIR(info.st_mode):
            result[name]=(stat.S_IMODE(info.st_mode),"directory")
        else:
            with path.open("rb") as file:
                hasher=hashlib.sha256()
                for chunk in iter(lambda: file.read(1024*1024),b""): hasher.update(chunk)
                digest=hasher.hexdigest()
            result[name]=(stat.S_IMODE(info.st_mode),info.st_size,digest)
    return result

def compare_exact(first,second):
    require(content_snapshot(first)==content_snapshot(second),"bundle file paths, bytes or modes differ")
    print("Exact bundle file paths, bytes and modes match")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="action",required=True)
    st=sub.add_parser("stage")
    for key in ("host","helper","output","config"):st.add_argument("--"+key,type=pathlib.Path,required=True)
    st.add_argument("--production",action="store_true",help="refuse reserved preview-only metadata domains")
    for cmd in ("inspect-preview","seal-pin","verify","distribution","archive","compare-distribution"):
        item=sub.add_parser(cmd);item.add_argument("app",type=pathlib.Path)
        if cmd=="archive":item.add_argument("output",type=pathlib.Path)
        if cmd=="compare-distribution":item.add_argument("other",type=pathlib.Path)
    a=p.parse_args()
    try:
        if a.action=="stage":stage(a)
        elif a.action=="inspect-preview":
            host,_,_=inspect(a.app)
            require(PIN not in host,"preview is not a signed candidate")
            print("Unsigned structure and archive limits verified; no signature claim")
        elif a.action=="seal-pin":
            host,_,config=inspect(a.app)
            require(PIN not in host,"refusing to replace an existing helper pin")
            pin=verify_code(a.app/HELPER,config["TeamID"],config["HelperIdentifier"])
            validate_metadata_config(config,production=True)
            host[PIN]=pin
            write_plist(a.app/PLIST,host)
            print("Final signed helper CDHash recorded; outer host MUST be signed next")
        elif a.action=="verify":verify(a.app)
        elif a.action=="distribution":verify_distribution(a.app)
        elif a.action=="compare-distribution":
            verify_distribution(a.app);verify_distribution(a.other)
            compare_exact(a.app,a.other)
        elif a.action=="archive":
            verify_distribution(a.app)
            require(a.output.suffix==".aar" and not a.output.exists() and not a.output.is_symlink(),"new .aar output required")
            with tempfile.TemporaryDirectory(prefix=".verqod-aar-",dir=a.output.parent) as work:
                raw=pathlib.Path(work)/"candidate.aar"
                run("/usr/bin/aa","archive","-D",str(a.app),"-a","raw","-exclude-field","all","-include-field","mod,dat","-o",str(raw))
                require(0<raw.stat().st_size<=MAX_BYTES,"signed archive exceeds delivery cap")
                extracted=pathlib.Path(work)/"extracted";extracted.mkdir()
                run("/usr/bin/aa","extract","-i",str(raw),"-d",str(extracted))
                verify_distribution(extracted/"Keynod.app")
                compare_exact(a.app,extracted/"Keynod.app")
                raw.rename(a.output)
            print("Signed raw AAR generated within limits and exact extracted signature reverified")
    except (OSError,ValueError,subprocess.SubprocessError,plistlib.InvalidFileException) as error:
        print(f"Verqod packaging refused: {error}",file=sys.stderr)
        sys.exit(1)

if __name__=="__main__":main()
