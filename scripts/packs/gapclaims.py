"""The claims several cores hold on one reported file, when its host leaves the report."""

from __future__ import annotations

SetRecord = tuple[tuple, dict, bool, "tuple[dict, dict | None] | None"]


def hand_on_settled(
    undeclared: list[dict], records: list[SetRecord], settled: set[int],
) -> tuple[list[dict], list[SetRecord]]:
    """The report without the entries a launcher place settles.

    A settled entry that hosts the claims of other cores hands them to the
    first one left: Batocera's launcher gives DuckStation a BIOS under its
    own name, and Riverhorse, which reads the label DuckStation no longer
    opens, lost it wherever DuckStation runs too. The set records follow the
    new host, so a set settled later still finds its members.
    """
    out: list[dict] = []
    rehosted: dict[int, dict] = {}
    for entry in undeclared:
        held = entry.get("other_claims") or []
        claims = [c for c in held if id(c) not in settled]
        host = entry
        if id(entry) in settled:
            if not claims:
                continue
            host, claims = claims[0], claims[1:]
            rehosted[id(entry)] = host
        if claims:
            host["other_claims"] = claims
        elif held:
            host.pop("other_claims", None)
        out.append(host)
    if not rehosted:
        return out, records
    return out, [(keys, f, fills, _rehost(ref, rehosted)) for keys, f, fills, ref in records]


def _rehost(
    ref: tuple[dict, dict | None] | None, rehosted: dict[int, dict],
) -> tuple[dict, dict | None] | None:
    """A set record's reference once its host was replaced."""
    if ref is None or ref[1] is None:
        return ref
    entry, host = ref
    current = rehosted.get(id(host))
    if current is None:
        return ref
    return entry, None if current is entry else current


def split_bundled_claims(undeclared: list[dict]) -> list[dict]:
    """A file one emulator installs itself, another reads from the pack.

    The first profile reading a requirement hosts the claims of the others,
    and a host installed with its emulator is left out of the pack with all
    of them: DraStic brings its own usrcheat.dat, and ROCKNIX's DSPerate,
    which reads the same file, lost it wherever DraStic runs too. Built for
    a board without DraStic, the pack carried it.

    The other way round, a claim installed with its emulator is no copy the
    pack offers: RetroPie installs the PPSSPP assets, and a board without
    the core hosting the path was sent PPSSPP's own ppge_atlas.meta.
    """
    out: list[dict] = []
    for entry in undeclared:
        claims = entry.get("other_claims") or []
        own = [c for c in claims if c.get("bundled")]
        rest = [c for c in claims if not c.get("bundled")]
        hosted, moved = (own, rest) if entry.get("bundled") else (rest, own)
        if not moved:
            out.append(entry)
            continue
        kept = {k: v for k, v in entry.items() if k != "other_claims"}
        if hosted:
            kept["other_claims"] = hosted
        promoted = dict(moved[0])
        if moved[1:]:
            promoted["other_claims"] = moved[1:]
        out += [kept, promoted]
    return out
