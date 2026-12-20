"""Use a project-local Wi-Fi archive for the private X4C deauth test build."""

import os
from hashlib import sha256
from pathlib import Path
from shutil import copy2
from subprocess import run


SOURCE_HASH = "acf1af8d20976e3c4792094b7eb67c5ce1dc47ea92124e572b8603ec08db23e3"
PATCHED_HASH = "de125fed521f92052e6053d596f3e81b4b29e7e7a14005a09fab67e076e3a2a1"
CHECK_SYMBOL = "ieee80211_raw_frame_sanity_check"


def file_hash(path):
    digest = sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def configure(env):
    platform = env.PioPlatform()
    package = Path(platform.get_package_dir("framework-arduinoespressif32-libs"))
    source = package / "esp32s3/lib/libnet80211.a"
    if not source.is_file() or file_hash(source) != SOURCE_HASH:
        raise RuntimeError("X4C Wi-Fi archive changed; revalidate the private deauth override")

    output = Path(env.subst("$BUILD_DIR")) / "private_deauth_wifi"
    output.mkdir(parents=True, exist_ok=True)
    archive = output / "libnet80211.a"
    if not archive.is_file() or file_hash(archive) != PATCHED_HASH:
        copy2(source, archive)
        toolchain = Path(platform.get_package_dir("toolchain-xtensa-esp-elf"))
        suffix = ".exe" if os.name == "nt" else ""
        objcopy = toolchain / f"bin/xtensa-esp32s3-elf-objcopy{suffix}"
        run([str(objcopy), f"--weaken-symbol={CHECK_SYMBOL}", str(archive)], check=True)
        if file_hash(archive) != PATCHED_HASH:
            raise RuntimeError("X4C private Wi-Fi archive patch did not match the verified output")

    env.Prepend(LIBPATH=[str(output)])


Import("env")  # noqa: F821 -- provided by PlatformIO
configure(env)  # noqa: F821
