"""Puts key files into the corpus of the fuzz target key_file: the published ones of the libraries
that we read keys with, from their packages in Cargo's own folder. No private key lies in this
repository, so they are not among the tracked seeds. Run in any folder: python3 -I fuzz/key_seeds.py
"""

import json
import pathlib
import shutil
import subprocess

FUZZ = pathlib.Path(__file__).resolve().parent
SEEDS = {
    "pkcs1": ["rsa2048-priv.pem"],
    "pkcs8": ["p256-priv.pem", "ed25519-encpriv-aes256-scrypt.pem"],
    "sec1": ["p256-priv.pem"],
    "ssh-key": [
        "id_ed25519",
        "id_ed25519.aes256-ctr.enc",
        "id_ed25519.ppk",
        "id_rsa_3072.ppk2",
        "id_rsa_3072_enc.ppk2",
    ],
}


def main() -> None:
    answer = subprocess.run(
        ["cargo", "metadata", "--format-version=1", "--locked", "--offline"],
        cwd=FUZZ,
        check=True,
        stdout=subprocess.PIPE,
    )
    folders = {
        package["name"]: pathlib.Path(package["manifest_path"]).parent
        for package in json.loads(answer.stdout)["packages"]
        if package["name"] in SEEDS
    }
    corpus = FUZZ / "corpus" / "key_file"
    corpus.mkdir(parents=True, exist_ok=True)
    for package, files in SEEDS.items():
        for file in files:
            shutil.copyfile(folders[package] / "tests" / "examples" / file, corpus / f"{package}-{file}")


if __name__ == "__main__":
    main()
