"""Public metadata origin and unsigned refresh-plan validation; no network/signing."""
import base64
import re
from urllib.parse import urlsplit

GITHUB_BASE = "https://github.com/OnurrUgur/keynod/releases/"
CDN = "release-assets.githubusercontent.com"
MAX_BYTES = 64 * 1024 * 1024
MAX_TIME = 4_102_444_800
MAX_UINT64 = 2**64 - 1

def require(condition, message):
    if not condition:
        raise ValueError(message)

def dns_host(host):
    return (isinstance(host,str) and len(host)<=253 and "." in host
            and bool(re.search("[a-z]",host.split(".")[-1]))
            and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",label)
                    for label in host.split(".")))

def validate_metadata_config(data, *, production=False):
    """The metadata pair is mutable, assets are immutable, origins are separate."""
    origin=data.get("MetadataOrigin")
    require(isinstance(origin,str) and origin.startswith("https://"),"explicit HTTPS metadata origin required")
    host=origin[len("https://"):]
    require(dns_host(host) and host not in {"github.com",CDN},"metadata origin must be a distinct canonical HTTPS DNS host without path/port")
    if production:
        require(not (host in {"example.com","example.net","example.org"}
                     or host.endswith((".invalid",".example",".test",".localhost",".local",
                                       ".example.com",".example.net",".example.org"))),
                "reserved preview metadata origin cannot be used for a production candidate")
    require(data.get("ReleaseBase")==GITHUB_BASE+"download/" and data.get("AssetPrefix")=="Keynod-arm64-",
            "unexpected immutable official release base/asset prefix")
    paths=[]
    for label,filename in (("AuthorizationURL","authorization.json"),("ManifestURL","manifest.json")):
        url=data.get(label)
        require(isinstance(url,str) and url.startswith(origin+"/") and len(url)<=4096,"metadata endpoint must be on compiled origin")
        path=url[len(origin):]
        parsed=urlsplit(url)
        parts=path[1:].split("/")
        require(parsed.scheme=="https" and parsed.netloc==host and not parsed.query and not parsed.fragment
                and len(parts)>=2 and parts[-1]==filename
                and all(re.fullmatch(r"[A-Za-z0-9_.-]+",p) and p not in {".",".."} for p in parts),
                "metadata endpoint requires canonical path and exact signed filename")
        paths.append(parts[:-1])
    require(paths[0]==paths[1],"metadata pair must share a directory for consistent refresh")
    require(data.get("AssetRedirectHosts")==[CDN],"only the GitHub release asset CDN is authorized")

def canonical_public_key(value):
    require(isinstance(value,str),"public key must be base64 text")
    decoded=base64.b64decode(value,validate=True)
    require(len(decoded)==32 and base64.b64encode(decoded).decode()==value,"expected canonical 32-byte public key")
    return decoded

def stable_version(value):
    require(isinstance(value,str) and re.fullmatch(r"(?:0|[1-9][0-9]{0,19})\.(?:0|[1-9][0-9]{0,19})\.(?:0|[1-9][0-9]{0,19})",value)
            and all(int(p)<=MAX_UINT64 for p in value.split(".")),"invalid stable version")
    return tuple(map(int,value.split(".")))

def integer(value,label,upper=MAX_UINT64):
    require(type(value) is int and 0<value<=upper,f"invalid {label}")
    return value
