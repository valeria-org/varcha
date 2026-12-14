"""Time the three Python stream APIs on the same installed wheel and input.

Run in an isolated interpreter with "python -I benchmarks/bindings.py".
All three paths must complete a full boundary and form-ID comparison first.
"""
from platform import python_version
from statistics import median
from time import perf_counter_ns

from varcha import Decoder, Target


# Identical byte patterns to comparison/src/main.rs, with shorter repeats to
# keep the cost of constructing Python values reasonable on a development host.
CASES = (
    (Target.X86, "554889e54883ec2031c0488b4424084801d875f54883c4205dc3", 10),
    (Target.ARM, "200400912000028b400000541f2003d5c0035fd6", 5),
    (Target.CIL, "0203580a061f045a2a", 8),
)
REPEATS = 1024
METHODS = ("iterator", "batch", "scan")


def rows(decoder, method):
    if method == "iterator":
        yield from decoder
        return
    read = getattr(decoder, method)
    while decoder.can_decode:
        yield from read(64)


def check(profile, data, count):
    expected = []
    for method in METHODS:
        decoder = Decoder(profile, data)
        if method == "scan":
            actual = [(s.position, s.length, s.ip, s.advance, s.code, s.flow, s.available)
                      for s in rows(decoder, method)]
        else:
            actual = [(i.origin.position, i.len, i.ip, i.advance, i.code, i.flow, i.available)
                      for i in rows(decoder, method)]
        if len(actual) != count or decoder.position != len(data):
            raise ValueError(f"{method} incomplete stream")
        if expected and actual != expected:
            raise ValueError(f"{method} fields differ from iterator")
        expected = actual
    return sum(row[4] for row in expected)


def measure(profile, data, method, count, checksum):
    start = perf_counter_ns()
    decoder = Decoder(profile, data)
    seen = value = 0
    for i in rows(decoder, method):
        value += i.code
        seen += 1
    elapsed = perf_counter_ns() - start
    if (seen, value, decoder.position) != (count, checksum, len(data)):
        raise ValueError(f"mismatch in {method}")
    return elapsed / count


def main():
    print("python,target,bytes,fnv64,instructions,iterator_ns,batch64_ns,scan64_ns")
    for profile, hex_data, per_example in CASES:
        data = bytes.fromhex(hex_data) * REPEATS
        h = 0xcbf29ce484222325
        for b in data:
            h = ((h ^ b) * 0x100000001b3) & 0xffffffffffffffff
        count = REPEATS * per_example
        checksum = check(profile, data, count)
        times = {key: [] for key in METHODS}
        for sample in range(9):
            rotation = sample % len(METHODS)
            for key in METHODS[rotation:] + METHODS[:rotation]:
                times[key].append(measure(profile, data, key, count, checksum))
        print(python_version(), profile.name, len(data), f"{h:016x}", count,
              *(f"{median(times[key]):.2f}" for key in METHODS), sep=",")


if __name__ == "__main__":
    main()
