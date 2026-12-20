"""Compare local alerts with labeled lab runs. No network or report submission."""
import argparse
import collections
import json
import re
import sys


def events(stream):
    for line in stream:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if not isinstance(row, dict):
            continue
        fingerprint = row.get("behavior", "")
        if (row.get("qualified") is True and row.get("level") == "alert"
                and re.fullmatch(r"[a-f0-9]{24}", str(row.get("source")))
                and isinstance(fingerprint, str)
                and re.fullmatch(r"v1/[SLMTX012]{5,9}/(browser|python|curl|go|other|none)\+?", fingerprint)):
            yield row


def identify(samples, stream):
    # Distinct labeled sessions only. Ambiguous and control matches veto a tag.
    counts = collections.defaultdict(lambda: collections.defaultdict(set))
    controls = set()
    for label, sample in samples:
        for row in events(sample):
            fp = row["behavior"]
            counts[fp][label].add(row["source"])
            if label == "CONTROL":
                controls.add(row["source"])
    for row in events(stream):
        fp = row["behavior"]
        hits = counts[fp]
        label = "unknown"
        if controls and len(hits) == 1 and "CONTROL" not in hits:
            name, sessions = next(iter(hits.items()))
            if len(sessions - {row["source"]}) >= 3:
                label = name
        yield {"source": row["source"], "behavior": fp, "candidate": label}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("samples", nargs="+", metavar="LABEL=sample.jsonl")
    args = parser.parse_args()
    from contextlib import ExitStack
    with ExitStack() as stack:
        samples = []
        for item in args.samples:
            label, sep, path = item.partition("=")
            label = label.upper()
            if not sep or not re.fullmatch("[A-Z0-9_-]{1,32}", label):
                parser.error("Expected LABEL=sample.jsonl")
            samples.append((label, stack.enter_context(open(path, encoding="utf-8"))))
        for record in identify(samples, sys.stdin):
            print(json.dumps(record))


if __name__ == "__main__":
    main()
