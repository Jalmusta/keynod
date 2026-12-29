#!/usr/bin/env python3
"""Unsigned feed planning regression tests; no network, signer or real credential."""
import base64
import hashlib
import json
import pathlib
import plistlib
import subprocess
import sys
import tempfile
import unittest

ROOT=pathlib.Path(__file__).resolve().parents[2]
PLAN=ROOT/"scripts/plan-verqod-feed.py"
DAY=86400

class FeedPlanTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=pathlib.Path(self.temp.name)
        self.start=1_900_000_000
        self.asset=self.root/"Keynod-arm64-0.5.0.aar";self.asset.write_bytes(b"harmless archive-shape fixture")
        self.config=self.root/"public-config.plist"
        self.cfg={"MetadataOrigin":"https://metadata.example.invalid",
            "AuthorizationURL":"https://metadata.example.invalid/keynod/stable/authorization.json",
            "ManifestURL":"https://metadata.example.invalid/keynod/stable/manifest.json",
            "ReleaseBase":"https://github.com/OnurrUgur/keynod/releases/download/",
            "AssetPrefix":"Keynod-arm64-","AssetRedirectHosts":["release-assets.githubusercontent.com"],
            "HostBundleIdentifier":"dev.fixture.app","RootPublicKey":base64.b64encode(bytes(range(32))).decode(),
            "MinimumEpoch":1,"MinimumSequence":10,"MinimumLaunchableBuild":5}
        self.config.write_bytes(plistlib.dumps(self.cfg))
        self.auth=self.root/"unsigned-auth.json"
        self.grant={"schema":1,"product":"dev.fixture.app","channel":"stable","epoch":1,
            "onlinePublicKey":base64.b64encode(bytes(range(1,33))).decode(),"minimumSequence":10,
            "maximumSequence":99,"issuedAt":self.start-60,"expiresAt":self.start+89*DAY}
        self.write_auth()
    def tearDown(self):self.temp.cleanup()
    def write_auth(self):self.auth.write_text(json.dumps(self.grant))
    def invoke(self,name="initial",sequence=10,issued=None,expires=None,previous=None,asset=None,version="0.5.0",build=5):
        issued=self.start if issued is None else issued
        expires=issued+21*DAY if expires is None else expires
        out=self.root/name
        args=[sys.executable,str(PLAN),"--config",str(self.config),"--authorization-payload",str(self.auth),
              "--asset",str(asset or self.asset),"--version",version,"--build",str(build),"--minimum-os","14.0.0",
              "--sequence",str(sequence),"--issued-at",str(issued),"--expires-at",str(expires),"--output",str(out)]
        if previous:args+=["--previous-plan",str(previous)]
        return subprocess.run(args,text=True,capture_output=True),out
    def initial(self):
        result,out=self.invoke();self.assertEqual(result.returncode,0,result.stderr)
        return out/"UNSIGNED-refresh-plan.json"
    def test_refresh_same_asset_day31_higher_sequence(self):
        previous=self.initial();issue=self.start+31*DAY
        result,out=self.invoke("refresh",sequence=11,issued=issue,previous=previous)
        self.assertEqual(result.returncode,0,result.stderr)
        old=json.loads(previous.read_text());new=json.loads((out/"UNSIGNED-refresh-plan.json").read_text())
        self.assertEqual(new["status"],"UNSIGNED_PREVIEW_NOT_AUTHORIZED_FOR_PUBLICATION")
        for key in ("assetURL","assetSize","sha256","version","build"):
            self.assertEqual(old["manifest"][key],new["manifest"][key])
        self.assertEqual(new["manifest"]["sequence"],11)
        self.assertEqual(new["manifest"]["issuedAt"],issue)
        self.assertLess(old["manifest"]["expiresAt"],issue)
        self.assertNotIn("signature",new)
        payload=(out/"UNSIGNED-manifest-payload.json").read_bytes()
        self.assertEqual(hashlib.sha256(payload).hexdigest(),new["manifestPayloadSHA256"])
        self.assertFalse((out/"manifest.json").exists())
    def test_replayed_same_sequence_and_asset_mutation_refused(self):
        previous=self.initial();issue=self.start+31*DAY
        result,out=self.invoke("replay",issued=issue,previous=previous)
        self.assertNotEqual(result.returncode,0)
        self.assertFalse(out.exists())
        self.asset.write_bytes(b"changed immutable archive")
        result,out=self.invoke("drift",sequence=11,issued=issue,previous=previous)
        self.assertNotEqual(result.returncode,0)
        self.assertFalse(out.exists())
    def test_never_extend_manifest_or_root_grant_validity(self):
        result,out=self.invoke("ttl",expires=self.start+31*DAY)
        self.assertNotEqual(result.returncode,0);self.assertFalse(out.exists())
        result,out=self.invoke("grant",sequence=11,issued=self.start+80*DAY)
        self.assertNotEqual(result.returncode,0);self.assertFalse(out.exists())
    def test_grant_same_epoch_mutation_refused_new_epoch_floor(self):
        previous=self.initial()
        self.grant["expiresAt"]+=1;self.write_auth()
        result,out=self.invoke("same",sequence=11,issued=self.start+31*DAY,previous=previous)
        self.assertNotEqual(result.returncode,0)
        self.grant.update(epoch=2,minimumSequence=100,maximumSequence=199,
                          issuedAt=self.start+80*DAY,expiresAt=self.start+170*DAY)
        self.grant["onlinePublicKey"]=base64.b64encode(bytes(range(2,34))).decode()
        self.write_auth()
        result,out=self.invoke("rotate",sequence=100,issued=self.start+90*DAY,previous=previous)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(json.loads((out/"UNSIGNED-refresh-plan.json").read_text())["authorization"]["epoch"],2)
    def test_origin_change_or_existing_output_refused(self):
        previous=self.initial()
        result,out=self.invoke()
        self.assertNotEqual(result.returncode,0)
        self.cfg["MetadataOrigin"]="https://next.example.invalid"
        self.cfg["AuthorizationURL"]="https://next.example.invalid/keynod/stable/authorization.json"
        self.cfg["ManifestURL"]="https://next.example.invalid/keynod/stable/manifest.json"
        self.config.write_bytes(plistlib.dumps(self.cfg))
        result,out=self.invoke("changed-origin",sequence=11,issued=self.start+31*DAY,previous=previous)
        self.assertNotEqual(result.returncode,0)
    def test_wrong_asset_filename_and_symlink_refused(self):
        bad=self.root/"wrong.aar";bad.write_bytes(self.asset.read_bytes())
        result,out=self.invoke("wrong-name",asset=bad)
        self.assertNotEqual(result.returncode,0)
        self.asset.unlink();self.asset.symlink_to(bad)
        result,out=self.invoke("symlink")
        self.assertNotEqual(result.returncode,0)

if __name__=="__main__":unittest.main()
