#!/usr/bin/env python3
"""UNSIGNED local preview planner; never signs, transports or publishes a feed.

This tool catches configuration, lifetime, sequence and immutable asset drift.
A prior plan is not authenticated evidence. A production signer must independently
verify the root-signed grant, prior signed manifest and durable published ledger;
no signing key, private key, login, HTTP request or deploy path is provided here.
"""
import argparse
import hashlib
import json
import os
import pathlib
import plistlib
import re
import stat
import sys
import tempfile

from verqod_feed import (validate_metadata_config,canonical_public_key,stable_version,
                         integer,require,MAX_BYTES,MAX_TIME)
STATUS="UNSIGNED_PREVIEW_NOT_AUTHORIZED_FOR_PUBLICATION"
CONFIG_KEYS=("MetadataOrigin","AuthorizationURL","ManifestURL","ReleaseBase","AssetPrefix","AssetRedirectHosts")
AUTH_FIELDS={"schema","product","channel","epoch","onlinePublicKey","minimumSequence","maximumSequence","issuedAt","expiresAt"}
MANIFEST_FIELDS={"schema","product","channel","version","build","sequence","issuedAt","expiresAt","minimumOS","assetURL","assetSize","sha256"}
DAY=86400

def canonical(value):
    # The schema is constrained to canonical ASCII names, numbers and base64.
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def no_duplicates(pairs):
    result={}
    for key,value in pairs:
        require(key not in result,"duplicate JSON key")
        result[key]=value
    return result

def read_regular(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as f:
        before=os.fstat(f.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and 0<before.st_size<=limit,
                "input must be bounded regular file without links")
        data=f.read(limit+1)
        after=os.fstat(f.fileno())
        require(len(data)==before.st_size and len(data)<=limit and
                (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns)==
                (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns),"input changed or exceeds bound")
        return data

def read_json(path,limit=96*1024):
    return json.loads(read_regular(path,limit),object_pairs_hook=no_duplicates)

def get_config(path):
    cfg=plistlib.loads(read_regular(path,96*1024))
    require(isinstance(cfg,dict),"public config must be plist dictionary")
    validate_metadata_config(cfg)
    product=cfg.get("HostBundleIdentifier")
    require(isinstance(product,str) and len(product)<=128 and re.fullmatch(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+",product),
            "invalid product")
    canonical_public_key(cfg.get("RootPublicKey"))
    for key in ("MinimumEpoch","MinimumSequence","MinimumLaunchableBuild"):
        integer(cfg.get(key),key)
    # Root public *key* fingerprint is part of the planning identity.
    return cfg,{**{key:cfg[key] for key in CONFIG_KEYS},
                "rootPublicKeySHA256":hashlib.sha256(canonical_public_key(cfg["RootPublicKey"])).hexdigest(),
                "product":product,
                **{key:cfg[key] for key in ("MinimumEpoch","MinimumSequence","MinimumLaunchableBuild")}}

def validate_auth(auth,cfg):
    require(isinstance(auth,dict) and set(auth)==AUTH_FIELDS and type(auth["schema"]) is int and auth["schema"]==1,
            "authorization must be the exact unsigned payload schema")
    require(auth["product"]==cfg["HostBundleIdentifier"] and auth["channel"]=="stable","authorization product/channel mismatch")
    online=canonical_public_key(auth["onlinePublicKey"])
    require(online!=canonical_public_key(cfg["RootPublicKey"]),"online and root public keys must be different")
    epoch=integer(auth["epoch"],"epoch")
    low=integer(auth["minimumSequence"],"minimumSequence")
    high=integer(auth["maximumSequence"],"maximumSequence")
    issued=integer(auth["issuedAt"],"authorization issuedAt",MAX_TIME)
    expiry=integer(auth["expiresAt"],"authorization expiresAt",MAX_TIME)
    require(epoch>=cfg["MinimumEpoch"] and low>=cfg["MinimumSequence"] and low<=high and high-low<1000,
            "authorization range below compiled floor or too wide")
    require(issued<expiry and expiry-issued<=90*DAY,"authorization lifetime exceeds 90 days")

def validate_manifest(m,auth,cfg):
    require(isinstance(m,dict) and set(m)==MANIFEST_FIELDS and type(m["schema"]) is int and m["schema"]==1,
            "manifest must be exact schema")
    require(m["product"]==cfg["HostBundleIdentifier"] and m["channel"]=="stable","manifest product/channel mismatch")
    stable_version(m["version"]);stable_version(m["minimumOS"])
    build=integer(m["build"],"build")
    sequence=integer(m["sequence"],"sequence")
    issued=integer(m["issuedAt"],"manifest issuedAt",MAX_TIME)
    expiry=integer(m["expiresAt"],"manifest expiresAt",MAX_TIME)
    require(build>=cfg["MinimumLaunchableBuild"] and auth["minimumSequence"]<=sequence<=auth["maximumSequence"],
            "manifest build or sequence outside approved floor/range")
    require(auth["issuedAt"]<=issued<expiry<=auth["expiresAt"] and expiry-issued<=30*DAY,
            "manifest lifetime exceeds 30 days or root grant validity")
    require(m["assetURL"]==cfg["ReleaseBase"]+"v"+m["version"]+"/"+cfg["AssetPrefix"]+m["version"]+".aar",
            "immutable asset URL does not match release version")
    integer(m["assetSize"],"asset size",MAX_BYTES)
    require(isinstance(m["sha256"],str) and re.fullmatch(r"[0-9a-f]{64}",m["sha256"]),"invalid asset digest")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config",type=pathlib.Path,required=True,help="public compiled configuration plist")
    p.add_argument("--authorization-payload",type=pathlib.Path,required=True,help="PUBLIC unsigned grant payload for planning only")
    p.add_argument("--asset",type=pathlib.Path,required=True,help="exact local immutable AAR payload")
    p.add_argument("--version",required=True)
    p.add_argument("--build",type=int,required=True)
    p.add_argument("--minimum-os",required=True)
    p.add_argument("--sequence",type=int,required=True)
    p.add_argument("--issued-at",type=int,required=True,help="Unix seconds; choose actual publication time only during later authorized signing")
    p.add_argument("--expires-at",type=int,required=True)
    p.add_argument("--previous-plan",type=pathlib.Path,help="previous local unsigned plan; not an authenticated ledger")
    p.add_argument("--output",type=pathlib.Path,required=True,help="new local directory (never overwrite)")
    a=p.parse_args()
    try:
        require(not a.output.exists() and not a.output.is_symlink(),"output already exists")
        cfg,identity=get_config(a.config)
        stable_version(a.version);stable_version(a.minimum_os)
        expected_name=cfg["AssetPrefix"]+a.version+".aar"
        require(a.asset.name==expected_name,"asset filename must match exact release version")
        payload=read_regular(a.asset,MAX_BYTES)
        auth=read_json(a.authorization_payload)
        validate_auth(auth,cfg)
        manifest={"schema":1,"product":cfg["HostBundleIdentifier"],"channel":"stable","version":a.version,
                  "build":a.build,"sequence":a.sequence,"issuedAt":a.issued_at,"expiresAt":a.expires_at,
                  "minimumOS":a.minimum_os,"assetURL":cfg["ReleaseBase"]+"v"+a.version+"/"+expected_name,
                  "assetSize":len(payload),"sha256":hashlib.sha256(payload).hexdigest()}
        validate_manifest(manifest,auth,cfg)
        if a.previous_plan:
            previous=read_json(a.previous_plan)
            require(isinstance(previous,dict) and set(previous)=={"schema","status","identity","authorization",
                    "authorizationPayloadSHA256","manifest","manifestPayloadSHA256"} and type(previous["schema"]) is int and previous["schema"]==1
                    and previous["status"]==STATUS and previous["identity"]==identity,
                    "prior unsigned plan metadata identity differs")
            old_auth=previous["authorization"];old=previous["manifest"]
            validate_auth(old_auth,cfg);validate_manifest(old,old_auth,cfg)
            require(previous["authorizationPayloadSHA256"]==digest(old_auth) and previous["manifestPayloadSHA256"]==digest(old),
                    "prior plan payload digests differ")
            require(auth["epoch"]>=old_auth["epoch"],"authorization epoch rollback")
            if auth["epoch"]==old_auth["epoch"]:
                require(auth==old_auth,"same epoch authorization must remain byte-identical")
            else:
                require(auth["minimumSequence"]>old_auth["maximumSequence"],"new epoch sequence floor must exceed previous range")
            require(manifest["sequence"]>old["sequence"] and manifest["issuedAt"]>old["issuedAt"],
                    "refresh requires a new higher sequence and later issue time")
            # This is intentionally refresh-only for a release that already
            # exists. A new version requires a separate reviewed release plan.
            immutable=("version","build","minimumOS","assetURL","assetSize","sha256","product","channel")
            require(all(manifest[k]==old[k] for k in immutable),"refresh cannot replace an immutable release asset")
        plan={"schema":1,"status":STATUS,"identity":identity,"authorization":auth,
              "authorizationPayloadSHA256":digest(auth),"manifest":manifest,"manifestPayloadSHA256":digest(manifest)}
        # Never name unsigned payloads as public feed files or overwrite old
        # plans. Exactly one new private directory and no secret/network path.
        with tempfile.TemporaryDirectory(prefix=".feed-plan-",dir=a.output.parent) as work:
            out=pathlib.Path(work)/"output";out.mkdir(mode=0o700)
            for name,value in (("UNSIGNED-authorization-payload.json",auth),
                               ("UNSIGNED-manifest-payload.json",manifest),
                               ("UNSIGNED-refresh-plan.json",plan)):
                path=out/name;path.write_bytes(canonical(value));path.chmod(0o600)
            require(not a.output.exists() and not a.output.is_symlink(),"output appeared during planning")
            out.rename(a.output)
        print(f"UNSIGNED preview only: manifest sequence {manifest['sequence']}, immutable asset SHA-256 {manifest['sha256']}")
        print("No signature, authenticated ledger, network or publication performed.")
    except (OSError,ValueError,TypeError,KeyError,plistlib.InvalidFileException) as error:
        print(f"Feed plan refused: {error}",file=sys.stderr);sys.exit(1)

if __name__=="__main__":main()
