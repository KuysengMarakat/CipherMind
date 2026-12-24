"""Command-line helpers for CipherMind's hash tools."""
import argparse
import getpass
import sys

from modern.hashing import (
    calculate_digest, hash_password_bcrypt, verify_password_hash,
    hash_password_argon2, audit_password_hash,
)
from modern.hash_identifier import identify_hash


def _add_hash_commands(groups):
    """Add the `hash` group and its digest/identify/password subcommands."""
    hashing = groups.add_parser("hash", help="Digest and password-hash utilities")
    hash_commands = hashing.add_subparsers(dest="action", required=True)
    digest = hash_commands.add_parser("digest")
    digest.add_argument("--algorithm", choices=("md5", "sha1", "sha224", "sha256", "sha384", "sha512"), default="sha256")
    digest.add_argument("--text", required=True)
    identify = hash_commands.add_parser("identify")
    identify.add_argument("--value", required=True)
    password_hash = hash_commands.add_parser("password-hash")
    password_hash.add_argument("--algorithm", choices=("bcrypt", "argon2"), required=True)
    verify = hash_commands.add_parser("verify")
    verify.add_argument("--encoded-hash", required=True)
    audit = hash_commands.add_parser("audit")
    audit.add_argument("--encoded-hash", required=True)
    audit.add_argument("--wordlist", required=True)
    audit.add_argument("--max-candidates", type=int, default=100000)


def build_modern_parser():
    """Build the argparse parser for the `hash` command group."""
    parser = argparse.ArgumentParser(
        prog="python3 main.py",
        description="CipherMind hash utilities",
    )
    groups = parser.add_subparsers(dest="group", required=True)

    _add_hash_commands(groups)
    return parser


# --- Hash command handlers --------------------------------------------------

def _run_hash_digest(args):
    """Print a plain hexadecimal digest of some text."""
    result = calculate_digest(args.text, args.algorithm)
    print(f"Algorithm: {args.algorithm.upper()}")
    print(f"Digest   : {result}")
    if args.algorithm in ("md5", "sha1"):
        print("Warning: This digest is included for compatibility; it is not recommended for security-sensitive use.")
    return 0


def _run_hash_identify(args):
    """Guess the possible format(s) of a hash value from its shape."""
    matches = identify_hash(args.value)
    print("Possible format(s): " + (", ".join(matches) if matches else "No supported format recognized"))
    if matches:
        print("Note: Format identification is heuristic and cannot prove the original algorithm.")
    return 0


def _run_hash_password_hash(args):
    """Hash a prompted password with bcrypt or Argon2 and print the result."""
    password = getpass.getpass("Password to hash: ")
    if not password:
        raise ValueError("Password cannot be empty")
    if args.algorithm == "bcrypt":
        encoded = hash_password_bcrypt(password)
    else:
        encoded = hash_password_argon2(password)
    print(f"{args.algorithm.upper()} encoded hash:")
    print(encoded)
    return 0


def _run_hash_verify(args):
    """Check a prompted password against a hash; exit code 1 on mismatch."""
    password = getpass.getpass("Password to verify: ")
    valid = verify_password_hash(password, args.encoded_hash)
    print("Password matches" if valid else "Password does not match")
    return 0 if valid else 1


def _run_hash_audit(args):
    """Try a wordlist against a bcrypt/Argon2 hash and report the outcome."""
    result = audit_password_hash(
        args.encoded_hash,
        args.wordlist,
        max_candidates=args.max_candidates,
    )
    print(f"Algorithm : {result['algorithm']}")
    print(f"Candidates: {result['tested']}")
    if result["matched"]:
        print(f"Match     : {result['candidate']}")
    else:
        print("No match found in the supplied wordlist and candidate limit.")
    return 0


def _run_hash(args):
    """Dispatch a `hash` subcommand to the matching handler."""
    if args.action == "digest":
        return _run_hash_digest(args)
    if args.action == "identify":
        return _run_hash_identify(args)
    if args.action == "password-hash":
        return _run_hash_password_hash(args)
    if args.action == "verify":
        return _run_hash_verify(args)
    if args.action == "audit":
        return _run_hash_audit(args)
    raise ValueError("Unsupported hash command")


def run_modern_cli(argv=None):
    """Run a hash subcommand. Returns a process exit code."""
    parser = build_modern_parser()
    args = parser.parse_args(argv)
    try:
        return _run_hash(args)
    except Exception as error:
        detail = str(error) or error.__class__.__name__
        print(f"CipherMind error: {detail}", file=sys.stderr)
        return 2
