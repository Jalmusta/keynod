#!/usr/bin/env python3
"""Hermetic source-pin/packaging tests; no credentials, network or app launch."""
import json
import pathlib
import plistlib
import base64
import shutil
import subprocess
import tempfile
import unittest
import sys
import runpy

ROOT = pathlib.Path(__file__).resolve().parents[2]
RESOLVE = ROOT / "scripts/resolve-verqod.py"
STAGE = ROOT / "scripts/stage-verqod.py"

def run(*args, cwd=None):
    return subprocess.run(args, cwd=cwd, text=True, capture_output=True)

class SourcePinTests(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.t.name)
        self.source = self.root / "source"
        self.source.mkdir()
        run("git", "init", "-q", cwd=self.source).check_returncode()
        (self.source / "Package.swift").write_text("// synthetic fixture\n")
        (self.source / ".gitignore").write_text(".build/\n")
        run("git", "add", "Package.swift", ".gitignore", cwd=self.source).check_returncode()
        run("git", "-c", "user.name=Fixture", "-c", "user.email=fixture@invalid", "commit", "-qm", "fixture", cwd=self.source).check_returncode()
        self.rev = run("git", "rev-parse", "HEAD", cwd=self.source).stdout.strip()
        self.tree = run("git", "rev-parse", "HEAD^{tree}", cwd=self.source).stdout.strip()
        self.lock = self.root / "lock.json"
        self.lock.write_text(json.dumps({"schema":1,"mode":"private-preview","repository":None,"revision":self.rev,"tree":self.tree}))
        self.target = self.root / "destination"
    def tearDown(self):
        self.t.cleanup()
    def invoke(self, *extra):
        return run(sys.executable, str(RESOLVE), "--lock", str(self.lock), "--destination", str(self.target), "--locked", *extra)
    def test_private_source_exact_materialization(self):
        result = self.invoke("--source", str(self.source))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(run("git", "rev-parse", "HEAD", cwd=self.target).stdout.strip(), self.rev)
        self.assertEqual(run("git", "rev-parse", "HEAD^{tree}", cwd=self.target).stdout.strip(), self.tree)
        self.assertEqual(run("git", "status", "--porcelain", cwd=self.target).stdout, "")
    def test_dirty_sibling_refused_not_overwritten(self):
        self.assertEqual(self.invoke("--source",str(self.source)).returncode,0)
        (self.target/"Package.swift").write_text("dirty")
        self.assertNotEqual(self.invoke("--source",str(self.source)).returncode,0)
        self.assertEqual((self.target/"Package.swift").read_text(),"dirty")
    def test_ignored_artifact_refused_in_locked_checkout(self):
        self.assertEqual(self.invoke("--source",str(self.source)).returncode,0)
        (self.target/".build").mkdir()
        (self.target/".build"/"unexpected").write_text("ignored")
        self.assertNotEqual(self.invoke("--source",str(self.source)).returncode,0)
        self.assertEqual((self.target/".build"/"unexpected").read_text(),"ignored")
    def test_private_release_and_network_absence_refused(self):
        self.assertNotEqual(self.invoke("--release","--source",str(self.source)).returncode,0)
        self.assertNotEqual(self.invoke().returncode,0)
        self.assertFalse(self.target.exists())
    def test_wrong_tree_refused(self):
        value=json.loads(self.lock.read_text());value["tree"]="0"*40
        self.lock.write_text(json.dumps(value))
        self.assertNotEqual(self.invoke("--source",str(self.source)).returncode,0)
        self.assertFalse(self.target.exists())

class BundleStageTests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory(); self.root=pathlib.Path(self.t.name)
        fixture=self.root/"fixture.c";fixture.write_text("int main(void) {return 0;}\n")
        self.binary=self.root/"fixture"
        run("xcrun","clang","-arch","arm64",str(fixture),"-o",str(self.binary)).check_returncode()
        self.host=self.root/"Host.app";self.helper=self.root/"Helper.app"
        self.make_bundle(self.host,"dev.fixture.app","Keynod")
        self.make_bundle(self.helper,"dev.fixture.verqod.helper","VerqodHelper")
        self.config=self.root/"config.plist"
        ident="ABCDE12345.dev.fixture.app"
        self.value={"TeamID":"ABCDE12345","HostBundleIdentifier":"dev.fixture.app","HostVersion":"0.5.0",
          "HostBuild":5,"HostExecutable":"Keynod","HelperIdentifier":"dev.fixture.verqod.helper",
          "RootPublicKey":base64.b64encode(bytes(range(32))).decode(),
          "HostEntitlements":{"com.apple.application-identifier":ident,"keychain-access-groups":[ident]},
          "MinimumEpoch":1,"MinimumSequence":1,"MinimumLaunchableBuild":5,
          "ReleaseBase":"https://github.com/OnurrUgur/keynod/releases/download/",
          "AssetPrefix":"Keynod-arm64-",
          "MetadataOrigin":"https://metadata.example.invalid",
          "AuthorizationURL":"https://metadata.example.invalid/keynod/stable/authorization.json",
          "ManifestURL":"https://metadata.example.invalid/keynod/stable/manifest.json",
          "AssetRedirectHosts":["release-assets.githubusercontent.com"]}
        self.config.write_bytes(plistlib.dumps(self.value))
        self.out=self.root/"Keynod.app"
    def tearDown(self):self.t.cleanup()
    def make_bundle(self,root,identity,name):
        contents=root/"Contents";(contents/"MacOS").mkdir(parents=True)
        plist={"CFBundleIdentifier":identity,"CFBundleExecutable":name,"CFBundlePackageType":"APPL",
               "CFBundleShortVersionString":"0.5.0","CFBundleVersion":"5"}
        (contents/"Info.plist").write_bytes(plistlib.dumps(plist))
        shutil.copy2(self.binary,contents/"MacOS"/name)
    def invoke(self,*args):return run(sys.executable,str(STAGE),*map(str,args))
    def stage(self):return self.invoke("stage","--host",self.host,"--helper",self.helper,"--output",self.out,"--config",self.config)
    def test_stage_embeds_exact_helper_and_no_unsigned_pin(self):
        result=self.stage();self.assertEqual(result.returncode,0,result.stderr)
        h=self.out/"Contents/Helpers/VerqodHelper.app/Contents"
        self.assertTrue((h/"MacOS/VerqodHelper").is_file())
        host=plistlib.loads((self.out/"Contents/Info.plist").read_bytes())
        helper=plistlib.loads((h/"Info.plist").read_bytes())
        self.assertEqual(host["VerqodConfiguration"],helper["VerqodConfiguration"])
        self.assertNotIn("NativeUpdaterHelperCodeID",host)
        self.assertEqual(self.invoke("inspect-preview",self.out).returncode,0)
        self.assertNotEqual(self.invoke("seal-pin",self.out).returncode,0)
        self.assertNotEqual(self.invoke("verify",self.out).returncode,0)
        self.assertNotEqual(self.invoke("distribution",self.out).returncode,0)
    def test_raw_aar_field_modes_and_extract(self):
        self.stage().check_returncode()
        archive=self.root/"synthetic.aar"
        run("/usr/bin/aa","archive","-D",str(self.out),"-a","raw","-exclude-field","all","-include-field","mod,dat","-o",str(archive)).check_returncode()
        result=run("/usr/bin/aa","list","-v","-i",str(archive));result.check_returncode()
        lines=result.stdout.splitlines()
        self.assertEqual(lines[0],"D PAT=Keynod.app MOD=00755")
        for line in lines:
            self.assertRegex(line,r"^(?:D PAT=Keynod\.app(?:/[^ ]+)* MOD=00755|F PAT=Keynod\.app/[^ ]+ MOD=00(?:644|755) DAT\[\d+\])$")
        extracted=self.root/"extract";extracted.mkdir()
        run("/usr/bin/aa","extract","-i",str(archive),"-d",str(extracted)).check_returncode()
        result=self.invoke("inspect-preview",extracted/"Keynod.app")
        self.assertEqual(result.returncode,0,result.stderr)
    def test_distribution_assessment_requires_exact_notarized_source(self):
        sys.path.insert(0,str(ROOT/"scripts"))
        module=runpy.run_path(str(STAGE))
        check=module["require_notarized_source"]
        check("accepted\nsource=Notarized Developer ID\n")
        for text in ("accepted", "source=Developer ID", "source=Notarized Developer ID\nsource=Developer ID",
                     "source=Notarized Developer IDX"):
            with self.assertRaises(ValueError): check(text)
    def test_wrong_helper_identity_refused(self):
        self.value["HelperIdentifier"]="dev.fixture.app";self.config.write_bytes(plistlib.dumps(self.value))
        self.assertNotEqual(self.stage().returncode,0)
        self.assertFalse(self.out.exists())
    def test_reject_untrusted_redirect_and_config(self):
        self.value["AssetRedirectHosts"]=["malicious.invalid"];self.config.write_bytes(plistlib.dumps(self.value))
        self.assertNotEqual(self.stage().returncode,0)
    def test_metadata_origin_distinct_and_exact(self):
        self.value["AuthorizationURL"]="https://elsewhere.example.invalid/keynod/stable/authorization.json"
        self.config.write_bytes(plistlib.dumps(self.value))
        self.assertNotEqual(self.stage().returncode,0)
        self.assertFalse(self.out.exists())
        self.value["MetadataOrigin"]="https://github.com"
        self.value["AuthorizationURL"]="https://github.com/OnurrUgur/keynod/releases/latest/download/authorization.json"
        self.value["ManifestURL"]="https://github.com/OnurrUgur/keynod/releases/latest/download/manifest.json"
        self.config.write_bytes(plistlib.dumps(self.value))
        self.assertNotEqual(self.stage().returncode,0)
    def test_metadata_path_query_or_unsafe_origin_refused(self):
        self.value["ManifestURL"]+="?unexpected=1"
        self.config.write_bytes(plistlib.dumps(self.value))
        self.assertNotEqual(self.stage().returncode,0)
        self.value["MetadataOrigin"]="https://metadata.example.invalid:444"
        self.value["AuthorizationURL"]="https://metadata.example.invalid:444/keynod/stable/authorization.json"
        self.value["ManifestURL"]="https://metadata.example.invalid:444/keynod/stable/manifest.json"
        self.config.write_bytes(plistlib.dumps(self.value))
        self.assertNotEqual(self.stage().returncode,0)
    def test_production_stage_rejects_reserved_metadata_domain(self):
        result=self.invoke("stage","--production","--host",self.host,"--helper",self.helper,"--output",self.out,"--config",self.config)
        self.assertNotEqual(result.returncode,0)
        self.assertFalse(self.out.exists())
    def test_symlink_and_dirty_destination_refused(self):
        (self.helper/"Contents/bad").symlink_to(self.binary)
        self.assertNotEqual(self.stage().returncode,0)
        (self.helper/"Contents/bad").unlink()
        self.out.mkdir()
        self.assertNotEqual(self.stage().returncode,0)

if __name__=="__main__": unittest.main()
