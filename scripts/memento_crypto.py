#!/usr/bin/env python3
"""Project Memento Option 3: Dual-Layer Hybrid Signer, Packer & Offline Verifier.
- Layer 1: Keyless Sigstore OIDC DSSE Bundle (Fulcio X.509 + Rekor entry).
- Layer 2: Pure-SHA-256 Winternitz One-Time Signature (WOTS-SHA256, w=16) Ratchet.
"""
import argparse, base64, hashlib, hmac, json, os, sys
from pathlib import Path

W = 16
MAX_STEP = W - 1                           # 15 hash steps per 4-bit hex nibble
MSG_NIBBLES = 64                           # 256-bit SHA-256 digest = 64 hex nibbles
CSUM_NIBBLES = 3                           # max checksum 64 * 15 = 960 < 16^3 (4096)
TOTAL_CHAINS = MSG_NIBBLES + CSUM_NIBBLES  # 67 chains (2,144-byte raw signature)

EXPECTED_REPO = "Derek-Strasters/project-memento"
EXPECTED_WORKFLOW_SUFFIX = ".github/workflows/memento-attest.yml@refs/heads/main"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def chain_step(pub_salt: bytes, chain_idx: int, step_idx: int, val: bytes) -> bytes:
    header = pub_salt + chain_idx.to_bytes(2, "big") + step_idx.to_bytes(1, "big")
    return hashlib.sha256(header + val).digest()


def chain_walk(pub_salt: bytes, chain_idx: int, start: int, steps: int, val: bytes) -> bytes:
    out = val
    for s in range(start, start + steps):
        out = chain_step(pub_salt, chain_idx, s, out)
    return out


def msg_nibbles_with_checksum(digest_hex: str) -> list[int]:
    if len(digest_hex) != 64:
        raise ValueError("Digest must be 64 hex chars (SHA-256).")
    nibbles = [int(c, 16) for c in digest_hex.lower()]
    csum = sum(MAX_STEP - d for d in nibbles)
    return nibbles + [int(c, 16) for c in f"{csum:03x}"]


def derive_wots_keypair(seed_hex: str, block_index: int) -> tuple[bytes, list[bytes], str]:
    seed = bytes.fromhex(seed_hex.strip())
    if len(seed) < 32:
        raise ValueError("MEMENTO_WOTS_SEED must be at least 64 hex chars (256 bits).")
    pub_salt = hmac.new(seed, f"memento-salt:v1:{block_index}".encode(), hashlib.sha256).digest()[:16]
    sk = [
        hmac.new(seed, f"memento-sk:v1:{block_index}:{i}".encode(), hashlib.sha256).digest()
        for i in range(TOTAL_CHAINS)
    ]
    tips = b"".join(chain_walk(pub_salt, i, 0, MAX_STEP, sk[i]) for i in range(TOTAL_CHAINS))
    return pub_salt, sk, sha256_bytes(pub_salt + tips)


def collect_content_files(root: Path) -> list[Path]:
    items = []
    for rel in ["MEMENTO_ROOT.md", ".github/workflows/memento-attest.yml", "scripts/memento_crypto.py"]:
        p = root / rel
        if p.is_file():
            items.append(p)
    domains = root / "domains"
    if domains.is_dir():
        items.extend(p for p in domains.rglob("*") if p.is_file())
    return sorted(items, key=lambda p: p.relative_to(root).as_posix())


def verify_wots_record(record: dict, expected_pk_sha256: str | None = None) -> tuple[bool, str]:
    stmt = record["statement"]
    canonical = json.dumps(stmt, sort_keys=True, separators=(",", ":")).encode("utf-8")
    stmt_sha = sha256_bytes(canonical)
    if stmt_sha != record.get("statement_sha256"):
        return False, "Statement SHA-256 mismatch."
    target_pk = expected_pk_sha256 or stmt["wots_pk_sha256"]
    if stmt["wots_pk_sha256"] != target_pk:
        return False, "WOTS public-key commitment mismatch against prior block."
    wsig = record["wots_signature"]
    pub_salt = bytes.fromhex(wsig["pub_salt"])
    chains = wsig["chains"]
    if wsig.get("scheme") != "WOTS-SHA256-w16" or len(chains) != TOTAL_CHAINS:
        return False, "Invalid WOTS signature structure."
    lengths = msg_nibbles_with_checksum(stmt_sha)
    tips = [
        chain_walk(pub_salt, i, lengths[i], MAX_STEP - lengths[i], bytes.fromhex(h))
        for i, h in enumerate(chains)
    ]
    reconstructed = sha256_bytes(pub_salt + b"".join(tips))
    if not hmac.compare_digest(reconstructed, target_pk):
        return False, "WOTS-SHA256 hash-chain verification FAILED."
    return True, f"Block {stmt['block_index']} WOTS-SHA256 OK (next_pk={stmt['next_wots_pk_sha256'][:16]}...)"


def dsse_pae(payload_type: str, payload_bytes: bytes) -> bytes:
    pt = payload_type.encode("utf-8")
    return b"DSSEv1 " + str(len(pt)).encode() + b" " + pt + b" " + str(len(payload_bytes)).encode() + b" " + payload_bytes


def parse_sigstore_file(raw_text: str) -> dict:
    txt = raw_text.strip()
    try:
        obj = json.loads(txt)
        return obj[0] if isinstance(obj, list) else obj
    except json.JSONDecodeError:
        return json.loads(txt.splitlines()[0])


def verify_sigstore_bundle(sigstore_obj: dict, expected_manifest_sha256: str) -> tuple[bool, str]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    vm = sigstore_obj["verificationMaterial"]
    raw_cert = (
        vm.get("certificate", {}).get("rawBytes")
        or vm["x509CertificateChain"]["certificates"][0]["rawBytes"]
    )
    cert = x509.load_der_x509_certificate(base64.b64decode(raw_cert))
    env = sigstore_obj["dsseEnvelope"]
    payload_bytes = base64.b64decode(env["payload"])
    sig_bytes = base64.b64decode(env["signatures"][0]["sig"])

    pae = dsse_pae(env["payloadType"], payload_bytes)
    pub = cert.public_key()
    hash_map = {256: hashes.SHA256(), 384: hashes.SHA384(), 521: hashes.SHA512()}
    pub.verify(sig_bytes, pae, ec.ECDSA(hash_map.get(pub.key_size, hashes.SHA256())))

    in_toto = json.loads(payload_bytes.decode("utf-8"))
    digests = [s["digest"]["sha256"] for s in in_toto.get("subject", [])]
    if expected_manifest_sha256 not in digests:
        return False, "Manifest SHA-256 missing from DSSE in-toto subjects."

    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    uris = san.value.get_values_for_type(x509.UniformResourceIdentifier)
    if not any(EXPECTED_REPO in u and u.endswith(EXPECTED_WORKFLOW_SUFFIX) for u in uris):
        return False, f"Untrusted workflow SAN: {uris}"

    tlog = vm.get("tlogEntries", [{}])[0]
    ts = int(tlog.get("integratedTime") or 0)
    if ts:
        nb = int(cert.not_valid_before_utc.timestamp())
        na = int(cert.not_valid_after_utc.timestamp())
        if not (nb - 60 <= ts <= na + 60):
            return False, "Rekor integratedTime outside Fulcio certificate window."
    return True, f"Sigstore OIDC DSSE OK (Rekor logIndex={tlog.get('logIndex', 'n/a')})"


def cmd_sign(args: argparse.Namespace) -> None:
    root = Path(args.root).resolve()
    seed_hex = os.environ.get("MEMENTO_WOTS_SEED", "")
    if not seed_hex:
        sys.exit("ERROR: MEMENTO_WOTS_SEED environment variable is missing.")

    block_index = 0
    prev_sha = "0" * 64
    expected_pk = None
    if args.prev and Path(args.prev).is_file() and Path(args.prev).stat().st_size > 0:
        prev_bytes = Path(args.prev).read_bytes()
        prev_rec = json.loads(prev_bytes.decode("utf-8"))
        ok, msg = verify_wots_record(prev_rec)
        if not ok:
            sys.exit(f"ERROR: Prior ratchet block invalid: {msg}")
        block_index = prev_rec["statement"]["block_index"] + 1
        prev_sha = sha256_bytes(prev_bytes)
        expected_pk = prev_rec["statement"]["next_wots_pk_sha256"]

    files = collect_content_files(root)
    content_lines = [f"{sha256_bytes(p.read_bytes())}  {p.relative_to(root).as_posix()}" for p in files]
    content_manifest = "\n".join(content_lines) + "\n"
    content_manifest_sha = sha256_bytes(content_manifest.encode("utf-8"))

    pub_salt, sk, curr_pk = derive_wots_keypair(seed_hex, block_index)
    if expected_pk and curr_pk != expected_pk:
        sys.exit("ERROR: Derived WOTS key does not match prior block next_wots_pk_sha256.")
    _, _, next_pk = derive_wots_keypair(seed_hex, block_index + 1)

    stmt = {
        "protocol": "project-memento-hybrid-v1",
        "block_index": block_index,
        "git_commit": args.commit,
        "prev_ratchet_sha256": prev_sha,
        "content_manifest_sha256": content_manifest_sha,
        "wots_pk_sha256": curr_pk,
        "next_wots_pk_sha256": next_pk,
    }
    stmt_sha = sha256_bytes(json.dumps(stmt, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    lengths = msg_nibbles_with_checksum(stmt_sha)
    chains = [chain_walk(pub_salt, i, 0, lengths[i], sk[i]).hex() for i in range(TOTAL_CHAINS)]

    ratchet_obj = {
        "statement": stmt,
        "statement_sha256": stmt_sha,
        "wots_signature": {"scheme": "WOTS-SHA256-w16", "pub_salt": pub_salt.hex(), "chains": chains},
    }
    ratchet_bytes = (json.dumps(ratchet_obj, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (root / "memento_ratchet.json").write_bytes(ratchet_bytes)

    full_manifest = content_manifest + f"{sha256_bytes(ratchet_bytes)}  memento_ratchet.json\n"
    (root / "memento_manifest.sha256").write_text(full_manifest, encoding="utf-8")
    print(f"Signed Memento block_{block_index:04d} -> memento_manifest.sha256 ready for Sigstore.")


def cmd_pack(args: argparse.Namespace) -> None:
    root = Path(args.root).resolve()
    manifest_text = (root / "memento_manifest.sha256").read_text(encoding="utf-8")
    manifest_sha = sha256_bytes(manifest_text.encode("utf-8"))
    ratchet_obj = json.loads((root / "memento_ratchet.json").read_text(encoding="utf-8"))
    sigstore_obj = parse_sigstore_file(Path(args.sigstore_bundle).read_text(encoding="utf-8"))

    inline_files = {}
    for p in collect_content_files(root):
        rel = p.relative_to(root).as_posix()
        if rel == "MEMENTO_ROOT.md" or rel.startswith("domains/"):
            inline_files[rel] = p.read_text(encoding="utf-8")

    portable = {
        "format": "project-memento-portable-bundle-v1",
        "manifest_sha256": manifest_sha,
        "memento_manifest": manifest_text,
        "memento_ratchet": ratchet_obj,
        "sigstore_bundle": sigstore_obj,
        "inline_memory_files": inline_files,
    }
    out_path = Path(args.out)
    out_path.write_text(json.dumps(portable, indent=2) + "\n", encoding="utf-8")
    cmd_verify(argparse.Namespace(bundle=str(out_path), prev_bundle=""))


def cmd_verify(args: argparse.Namespace) -> None:
    portable = json.loads(Path(args.bundle).read_text(encoding="utf-8"))
    manifest_text = portable["memento_manifest"]
    manifest_sha = sha256_bytes(manifest_text.encode("utf-8"))
    if manifest_sha != portable["manifest_sha256"]:
        sys.exit("FAIL: Top-level manifest SHA-256 mismatch.")

    manifest_map = dict(
        reversed(line.split("  ", 1)) for line in manifest_text.strip().splitlines()
    )
    for rel, text in portable.get("inline_memory_files", {}).items():
        if sha256_bytes(text.encode("utf-8")) != manifest_map.get(rel):
            sys.exit(f"FAIL: Tampered inline memory file detected: {rel}")

    expected_pk = None
    if args.prev_bundle:
        prev_p = json.loads(Path(args.prev_bundle).read_text(encoding="utf-8"))
        expected_pk = prev_p["memento_ratchet"]["statement"]["next_wots_pk_sha256"]

    ok_wots, msg_wots = verify_wots_record(portable["memento_ratchet"], expected_pk)
    if not ok_wots:
        sys.exit(f"FAIL Layer 2: {msg_wots}")

    ok_sig, msg_sig = verify_sigstore_bundle(portable["sigstore_bundle"], manifest_sha)
    if not ok_sig:
        sys.exit(f"FAIL Layer 1: {msg_sig}")

    print(f"PASS [Layer 1]: {msg_sig}")
    print(f"PASS [Layer 2]: {msg_wots}")
    print(f"PASS [Files]:   Verified {len(portable.get('inline_memory_files', {}))} inline memory files.")


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_sign = sub.add_parser("sign")
    p_sign.add_argument("--root", default=".")
    p_sign.add_argument("--prev", default="")
    p_sign.add_argument("--commit", required=True)
    p_pack = sub.add_parser("pack")
    p_pack.add_argument("--root", default=".")
    p_pack.add_argument("--sigstore-bundle", required=True)
    p_pack.add_argument("--out", default="memento_bundle.json")
    p_ver = sub.add_parser("verify")
    p_ver.add_argument("bundle")
    p_ver.add_argument("--prev-bundle", default="")
    args = ap.parse_args()
    {"sign": cmd_sign, "pack": cmd_pack, "verify": cmd_verify}[args.cmd](args)


if __name__ == "__main__":
    main()
