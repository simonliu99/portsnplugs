import os
import re
import stat
import sys

SUFFIX_BYTES = 512
NANOSECONDS = 1_000_000_000
PERCENTAGE = rb" +\[(?:  [0-9]| [1-9][0-9]|100)%\]"


def has_progress_suffix(suffix: bytes) -> bool:
    rows = suffix.removesuffix(b"\n").rsplit(b"\n", 2)
    if len(rows) < 2 or not re.fullmatch(rb"\.{72}" + PERCENTAGE, rows[-2]):
        return False
    if re.fullmatch(rb"\.{1,72}" + PERCENTAGE, rows[-1]):
        return True
    return not suffix.endswith(b"\n") and re.fullmatch(rb"\.{1,72}", rows[-1]) is not None


def snapshot(metadata: os.stat_result) -> tuple[int, int, int]:
    return metadata.st_size, metadata.st_mtime_ns, metadata.st_ctime_ns


def age_seconds(path: str, sample: str) -> int | None:
    match = re.fullmatch(r"([0-9]{1,12})\.([0-9]{6})", sample)
    if match is None:
        return None
    sample_ns = int(match[1]) * NANOSECONDS + int(match[2]) * 1_000
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode):
                return None
            length = min(before.st_size, SUFFIX_BYTES)
            offset = before.st_size - length
            suffix = os.pread(fd, length, offset)
            after = os.fstat(fd)
        finally:
            os.close(fd)
    except OSError:
        return None
    if (len(suffix) != length or snapshot(before) != snapshot(after)
            or max(before.st_mtime_ns, before.st_ctime_ns) > sample_ns):
        return None
    if offset:
        suffix = suffix.partition(b"\n")[2]
    if not has_progress_suffix(suffix):
        return None
    return (sample_ns - before.st_mtime_ns) // NANOSECONDS


if __name__ == "__main__":
    age = age_seconds(*sys.argv[1:])
    if age is None:
        sys.exit(1)
    print(age, end="")
