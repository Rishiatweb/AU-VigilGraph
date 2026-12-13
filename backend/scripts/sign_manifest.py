"""Create a signing key or sign a scope manifest.

    python -m scripts.sign_manifest keygen --out ../demo_twin/.keys/manifest_signing
    python -m scripts.sign_manifest sign --manifest scope.json --key ../demo_twin/.keys/manifest_signing.key \
        --out ../demo_twin/signed_manifest.json
    python -m scripts.sign_manifest verify --signed ../demo_twin/signed_manifest.json \
        --trusted ../demo_twin/manifest_signing_key.pub

Private keys are written with a ``.key`` suffix and must never be committed.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from app.layer0_governance.manifest import ManifestError, generate_keypair, manifest_sha256, sign_manifest, verify_manifest
from app.schemas import ScopeManifest, SignedManifest


def _keygen(args: argparse.Namespace) -> int:
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    private, public = generate_keypair()
    key_path, pub_path = out.with_suffix(".key"), out.with_suffix(".pub")
    if key_path.exists() and not args.force:
        print(f"refusing to overwrite {key_path}; pass --force", file=sys.stderr)
        return 1
    key_path.write_text(private + "\n", encoding="utf-8")
    pub_path.write_text(public + "\n", encoding="utf-8")
    print(f"private key: {key_path} (keep secret)\npublic key:  {pub_path}")
    return 0


def _sign(args: argparse.Namespace) -> int:
    manifest = ScopeManifest.model_validate_json(Path(args.manifest).read_text(encoding="utf-8"))
    signed = sign_manifest(manifest, Path(args.key).read_text(encoding="utf-8").strip())
    Path(args.out).write_text(json.dumps(signed.model_dump(mode="json"), indent=2) + "\n", encoding="utf-8")
    print(f"signed {manifest.manifest_id} -> {args.out} (sha256 {manifest_sha256(signed)})")
    return 0


def _verify(args: argparse.Namespace) -> int:
    signed = SignedManifest.model_validate_json(Path(args.signed).read_text(encoding="utf-8"))
    trusted = Path(args.trusted).read_text(encoding="utf-8").split()
    try:
        manifest = verify_manifest(signed, trusted)
    except ManifestError as exc:
        print(f"INVALID: {exc}", file=sys.stderr)
        return 1
    print(f"OK: {manifest.manifest_id} for {manifest.organisation}, expires {manifest.expires_at.isoformat()}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    k = sub.add_parser("keygen")
    k.add_argument("--out", required=True, help="path prefix; writes <prefix>.key and <prefix>.pub")
    k.add_argument("--force", action="store_true")
    s = sub.add_parser("sign")
    s.add_argument("--manifest", required=True)
    s.add_argument("--key", required=True)
    s.add_argument("--out", required=True)
    v = sub.add_parser("verify")
    v.add_argument("--signed", required=True)
    v.add_argument("--trusted", required=True, help="file with one base64 public key per line")
    args = parser.parse_args(argv)
    return {"keygen": _keygen, "sign": _sign, "verify": _verify}[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
