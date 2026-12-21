"""Names the engine icalls of a client build.

The client's UnityPlayer registers its engine icalls under random names that change every build. A
random name is exactly as long as the real one, and the game's own wrappers in GameAssembly give
about a quarter of them away. This tool names the rest by what each function does with its data. It
only reads files, nothing of the client runs.

A function is written down as the fields it reads and writes, each as a path from an argument or a
global, together with the numbers, texts and imports it uses. BSG moves the fields of the engine's
classes around. The icalls that already have a name show where each field went, so a function of the
stock player can be written the way the client would have it and compared with the entries that have
a name of its length.

solve names a build. With --before it takes over the names of an earlier client first, which is the
closest thing to compare with. Most functions also kept their distance to their neighbours since
then, which settles the ones that look alike. Names already in the output table stay when it is for the same
player, so a name added there by hand is kept.

check hides a fifth of the known names at a time and counts how many come back right. solve does the
same with the names it gave and corrects those that all others speak against.

locate shows what the closest entries for one icall are, for naming it by hand.

usage: icallnames.py solve  <inputs> [--before <UnityPlayer.dll> <icalls.tsv>] -o <icall_solved.h> --all <icalls.tsv>
       icallnames.py check  <inputs> [--keep <icall_solved.h>]
       icallnames.py locate <inputs> [--keep <icall_solved.h>] <icall name>...

The inputs are the client's UnityPlayer.dll, the stock UnityPlayer.dll of the same Unity version, the
decrypted GameAssembly.dll, names.tsv from idanames and signatures.json from sigdump.cs.
"""
import argparse, bisect, math, pickle, sys, tempfile, zlib
from collections import Counter, defaultdict
from difflib import SequenceMatcher
from itertools import combinations
from multiprocessing import Pool
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import players
from signatures import Shapes, instance, parameters_of
from walk import walk_all

WORKERS = 12
# A name is given when the entry shares this much with it and leads every other choice by this much, or
# when it shares little but still twice as much as any other choice
SHARE, LEAD, FAINT, TIMES = 0.3, 0.1, 0.15, 2.0
SAME_FIELDS, FIELDS_LEAD = 0.7, 0.15
# Two known fields that moved by the same amount place an unknown one between them up to this far apart
FAR = 0x400
LONGEST = 500


def shape(event):
    if event[0] in "RW":
        return event[0], event[1][0], len(event[1]), event[2], event[3]
    return event


class Atlas:
    """Where the client keeps each field of the other player, learned from icalls with a name on both"""

    def __init__(self):
        self.votes, self.best = defaultdict(Counter), {}

    @staticmethod
    def steps(owners, path):
        """(place, offset) for every step of a path. A place is the class it starts in and the way from there"""
        if path[0] == "G":
            yield ("G",), path[1]
            for at in range(2, len(path)):
                yield path[:at], path[at]
            return
        start = (owners.get(path[0], path[0]),)
        for at in range(1, len(path)):
            yield start + path[1:at], path[at]

    def learn(self, owners, mine, theirs):
        matcher = SequenceMatcher(None, [shape(e) for e in mine], [shape(e) for e in theirs], autojunk=False)
        for i, j, size in matcher.get_matching_blocks():
            for x, y in zip(mine[i:i + size], theirs[j:j + size]):
                if x[0] not in "RW":
                    continue
                for (place, offset), (_, other) in zip(self.steps(owners, x[1]), self.steps(owners, y[1])):
                    if offset != "*" and other != "*":
                        self.votes[place][offset, other] += 1

    def settle(self):
        for place, votes in self.votes.items():
            offsets = defaultdict(Counter)
            for (offset, other), count in votes.items():
                offsets[offset][other] += count
            chosen = {}
            for offset, others in offsets.items():
                other, count = others.most_common(1)[0]
                if count >= 0.6 * sum(others.values()):
                    chosen[offset] = other
            self.best[place] = chosen, sorted(chosen)

    def moved(self, place, offset):
        if offset == "*":
            return offset
        chosen, ordered = self.best.get(place, ({}, []))
        if offset in chosen or place == ("G",):
            return chosen.get(offset)
        below = [o for o in ordered if o < offset][-1:]
        above = [o for o in ordered if o > offset][:1]
        if below and above and above[0] - below[0] <= FAR and chosen[below[0]] - below[0] == chosen[above[0]] - above[0]:
            return offset + chosen[below[0]] - below[0]
        return None

    def translate(self, owners, event):
        """The access as the client should make it, with None where a field's place is not known"""
        if event[0] not in "RW":
            return event
        return (event[0], (event[1][0], *(self.moved(place, offset) for place, offset in self.steps(owners, event[1])))) + event[2:]


class Weights:
    """An access few functions make says more than one they all make"""

    def __init__(self, views):
        self.count, self.total = Counter(), len(views)
        for events in views:
            self.count.update(events)

    def of(self, event):
        return math.log(1 + self.total / (1 + self.count.get(event, 0)))


def likeness(wanted, given, weights):
    """The weighted share of accesses two functions have in common, from 0 to 1"""
    exact, loose = {}, defaultdict(list)
    for event in given:
        if event[0] in "RW":
            exact[event[:3]] = event
            loose[shape(event)].append(event)
        else:
            exact[event] = event
    used, unsure = set(), []
    total = common = 0.0
    for event in wanted:
        if event[0] in "RW" and None in event[1]:
            unsure.append(event)
            continue
        found = exact.get(event[:3] if event[0] in "RW" else event)
        weight = weights.of(found or event)
        total += weight
        if found is not None:
            used.add(found)
            common += weight if found[-1] == event[-1] else weight / 2
    for event in unsure:
        found = next((other for other in loose.get(shape(event), ()) if other not in used
                      and all(a is None or a == b for a, b in zip(event[1][1:], other[1][1:]))), None)
        weight = 1.0 if found is None else min(weights.of(found), 2.0)
        total += weight
        if found is not None:
            used.add(found)
            common += 0.35 * weight
    total += sum(weights.of(event) for event in given if event not in used)
    return common / total if total else 0.0


def view(shapes, real, events):
    """(accesses of a function as one icall's arguments name them, the class of each argument that is an object)"""
    own, parameters = parameters_of(shapes, real)
    kinds = ([own[0]] if own[0] else []) + [p[0] for p in parameters]
    out = {}
    for event in events:
        if event[0] in "RW":
            path = event[1]
            # The self argument is the engine's object, the managed one that points to it or a struct holding that
            if path[0] == "A0" and own[0] == "w" and path[1:3] == (0, 16) and len(path) > 3:
                path = ("A0",) + path[3:]
            elif path[0] == "A0" and own[0] == "o" and path[1:2] == (16,) and len(path) > 2:
                path = ("A0",) + path[2:]
            elif path[0][0] == "A":
                at = int(path[0][1:])
                kind = kinds[at] if at < len(kinds) else "x"
                if at or kind != "p":
                    path = (kind + path[0],) + path[1:]
            event = (event[0], path) + event[2:]
        out.setdefault(event)
    return list(out)[:LONGEST], {"A0": instance(own) or "static"}


class Side:
    """One player to compare with. It knows which function each real name is and which names share a table"""

    def __init__(self, functions, groups, walked):
        self.functions, self.groups, self.walked = functions, groups, walked


class Client:
    def __init__(self, tables, walked):
        self.tables, self.walked = tables, walked
        self.func = {name: func for names, funcs in tables for name, func in zip(names, funcs)}


def buckets(client, side, known, named):
    """{(tables, length): real names without an entry}, from the tables that hold a name of the same group"""
    group_of = {real: group for group, reals in side.groups.items() for real in reals}
    real_of, tables_of = known | {name: real for real, name in named.items()}, defaultdict(set)
    for index, (names, _) in enumerate(client.tables):
        for name in names:
            if real_of.get(name) in group_of:
                tables_of[group_of[real_of[name]]].add(index)
    out, taken = defaultdict(list), set(real_of.values())
    for group, reals in side.groups.items():
        where = tuple(sorted(tables_of.get(group, ())))
        for real in reals:
            if where and real not in taken and real in side.functions:
                out[where, len(real)].append(real)
    return out


def own_fields(events):
    """The accesses to the arguments and what they point to, without the bookkeeping every setter does"""
    return [event for event in events if event[0] in "RW" and event[1][0] != "G" and event[1][1:2] != (0,)]


STATE = {}


def load_state(path):
    with open(path, "rb") as f:
        STATE.update(pickle.load(f))


def learn_part(job):
    _, pairs = job
    side, client, shapes, atlas = STATE["side"], STATE["client"], STATE["shapes"], Atlas()
    for real, func in pairs:
        mine, owners = view(shapes, real, side.walked[side.functions[real]])
        atlas.learn(owners, mine, view(shapes, real, client.walked[func])[0])
    return dict(atlas.votes)


def score_part(job):
    path, part = job
    if STATE.get("path") != path:
        load_state(path)
        STATE["path"] = path
    side, client, shapes = STATE["side"], STATE["client"], STATE["shapes"]
    atlas, weights, taken, out = STATE["atlas"], STATE["weights"], STATE["taken"], {}
    for (where, length), reals in part:
        names = [name for index in where for name in client.tables[index][0] if len(name) == length and name not in taken]
        for real in reals:
            mine, owners = view(shapes, real, side.walked[side.functions[real]])
            wanted = list(dict.fromkeys(atlas.translate(owners, event) for event in mine))
            # A function that only gives back a number says nothing about where it belongs
            if any(event[0] in "RWSF" for event in mine):
                fields = own_fields(wanted)
                for name in names:
                    given = view(shapes, real, client.walked[client.func[name]])[0]
                    out[real, name] = likeness(wanted, given, weights), likeness(fields, own_fields(given), weights)
    return out


class Crew:
    """Workers that hold both players, so a round only has to hand them what it learned"""

    def __init__(self, shapes, side, client):
        self.shapes, self.side, self.client, self.turn = shapes, side, client, 0
        self.folder = tempfile.TemporaryDirectory()
        path = Path(self.folder.name) / "players.pickle"
        path.write_bytes(pickle.dumps({"side": side, "client": client, "shapes": shapes}))
        self.pool = Pool(WORKERS, load_state, (path,))

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.pool.terminate()
        self.pool.join()
        self.folder.cleanup()

    def spread(self, run, items, state=None):
        self.turn += 1
        path = Path(self.folder.name) / f"round{self.turn}.pickle"
        path.write_bytes(pickle.dumps(state))
        yield from self.pool.imap_unordered(run, [(path, items[k::WORKERS * 4]) for k in range(WORKERS * 4)])


def compare(crew, known, named):
    """{(real name, random name): likeness} for everything without a name"""
    shapes, side, client = crew.shapes, crew.side, crew.client
    pairs = [(real, client.func[name]) for name, real in known.items() if name in client.func]
    pairs += [(real, client.func[name]) for real, name in named.items()]
    pairs = [(real, func) for real, func in pairs if real in side.functions and real in shapes.icalls]
    atlas = Atlas()
    for votes in crew.spread(learn_part, pairs):
        for place, found in votes.items():
            atlas.votes[place].update(found)
    atlas.settle()
    state = {"atlas": atlas, "weights": Weights([view(shapes, real, client.walked[func])[0] for real, func in pairs]),
             "taken": set(known) | set(named.values())}
    open_names = sorted(buckets(client, side, known, named).items(), key=str)
    scores = {}
    for part in crew.spread(score_part, open_names, state):
        scores.update(part)
    return scores


def pick(scores, side, client):
    """[(real name, random name)] where both are clearly each other's best.

    The first look is at everything two functions do, the second at the fields of the arguments alone. Names on
    one function count as one.
    """
    by_real, by_name, out, used = defaultdict(list), defaultdict(list), {}, set()
    for (real, name), values in scores.items():
        by_real[real].append((values, name))
        by_name[name].append((values, real))
    for look in (0, 1):
        for real in sorted(by_real):
            if real in out:
                continue
            values, best = max(by_real[real], key=lambda choice: (choice[0][look], choice[0], choice[1]))
            same = sorted(name for _, name in by_real[real] if client.func[name] == client.func[best])
            mine = side.functions[real]
            others = [v[look] for v, name in by_real[real] if client.func[name] != client.func[best]]
            others += [v[look] for name in same for v, other in by_name[name] if side.functions[other] != mine]
            value, next_best = values[look], max(others, default=0)
            if look:
                clear = value >= SAME_FIELDS and value - next_best >= FIELDS_LEAD and values[0] >= FAINT
            else:
                clear = value >= SHARE and value - next_best >= LEAD or value >= FAINT and value >= TIMES * next_best
            # Icalls that share a function take the entries that share one, but only when there are enough
            sharing = {other for name in same for _, other in by_name[name] if side.functions[other] == mine}
            free = [name for name in same if name not in used]
            if clear and free and len(sharing) <= len(same):
                used.add(free[0])
                out[real] = free[0]
    return sorted(out.items())


def rounds(crew, known, named, limit=8, quiet=False):
    """Names what it can, then again with the fields the new names showed, until little comes out"""
    for turn in range(limit):
        fresh = pick(compare(crew, known, named), crew.side, crew.client)
        named.update(fresh)
        if not quiet:
            print(f"  round {turn + 1}: {len(fresh)} names", flush=True)
        if len(fresh) < 5:
            break
    return named


def in_parts(crew, known, named, apart=False):
    """(names that are hidden, the scores of everything without them) in five parts

    Names of one class and length are hidden together, since those are the ones that get mixed up. With apart
    getters and setters are not, so the one still shows the field the other has to use.
    """
    def group(real):
        owner, method = real.split("::")
        return zlib.crc32(f"{owner}{len(real)}{method[:3] if apart else ''}".encode()) % 5

    for part in range(5):
        hidden = {real: name for real, name in named.items() if group(real) == part}
        left = {real: name for real, name in named.items() if real not in hidden}
        yield hidden, compare(crew, known, left)


def review(crew, known, named):
    """Replaces the names all others speak against, and swaps two that fit better the other way round"""
    func, corrected = crew.client.func, 0
    for apart in (False, True):
        better = {}
        for hidden, scores in in_parts(crew, known, named, apart):
            for real, name in pick(scores, crew.side, crew.client):
                if real not in hidden or func[name] == func[hidden[real]]:
                    continue
                value, before = scores[real, name][0], scores.get((real, hidden[real]), (0, 0))[0]
                if value - before >= 2 * LEAD or apart and value >= TIMES * before:
                    better[real] = name
            alike = defaultdict(list)
            for real, name in sorted(hidden.items()):
                if (real, name) in scores:
                    alike[len(real)].append((real, name))
            for pairs in alike.values():
                for (a, x), (b, y) in combinations(pairs, 2):
                    if func[x] != func[y] and (a, y) in scores and (b, x) in scores \
                            and scores[a, y][0] + scores[b, x][0] - scores[a, x][0] - scores[b, y][0] >= 2 * LEAD:
                        better[a], better[b] = y, x
        for real, name in sorted(better.items()):
            print(f"  corrected, {real} is {name} and not {named[real]}")
        corrected += len(better)
        # A getter and its setter can be wrong together, so what was hidden along with a wrong name is named again
        doubtful = {(real.split("::")[0], len(real)) for real in better} if not apart else set()
        for real, name in list(named.items()):
            if real in better or name in better.values() or (real.split("::")[0], len(real)) in doubtful:
                del named[real]
        for real, name in better.items():
            if name not in named.values():
                named[real] = name
        if better:
            rounds(crew, known, named)
    return corrected


def place(before, client, known, named):
    """Names what lies between two functions that moved by the same distance since the client before.

    The build keeps functions together in blocks, so what is between the two moved by that distance as well. The
    entry found there also has to have a name of the right length.
    """
    entries, found = defaultdict(list), 0
    for name, func in client.func.items():
        entries[func, len(name)].append(name)
    while True:
        name_of = {**{real: name for name, real in known.items()}, **named}
        taken = set(known) | set(named.values())
        pairs = sorted({(before.functions[real], client.func[name]) for real, name in name_of.items() if real in before.functions})
        olds, fresh = [old for old, _ in pairs], 0
        for real, func in sorted(before.functions.items()):
            low, high = bisect.bisect_left(olds, func) - 1, bisect.bisect_right(olds, func)
            if real in name_of or low < 0 or high == len(pairs):
                continue
            distance = pairs[low][1] - pairs[low][0]
            free = [name for name in entries.get((func + distance, len(real)), ()) if name not in taken]
            if free and pairs[high][1] - pairs[high][0] == distance:
                named[real] = min(free)
                taken.add(min(free))
                fresh += 1
        found += fresh
        if not fresh:
            print(f"  {found} names by their place", flush=True)
            return found


def read_before(player, table):
    """An earlier client as the player to compare with, from the list of names solve wrote for it"""
    real_of = dict(reversed(line.split("\t")) for line in Path(table).read_text(encoding="utf-8").splitlines())
    tables = players.Player(player).tables()
    functions = {real_of[name]: func for names, funcs in tables for name, func in zip(names, funcs) if name in real_of}
    groups = {index: [real_of[name] for name in names if name in real_of] for index, (names, _) in enumerate(tables)}
    return Side(functions, groups, walk_all(player, set(functions.values())))


def load(args):
    shapes = Shapes(args.signatures)
    player, stock = players.Player(args.player), players.Player(args.stock)
    tables = player.tables()
    functions, groups = {}, defaultdict(list)
    for real, func, group in stock.stock_registrations():
        functions[real] = func
        groups[group].append(real)
    known, inlined = players.game_names(args.assembly, args.names, tables, functions, groups)
    print(f"player {player.stamp:08X}: {len(tables)} tables with {sum(len(n) for n, _ in tables)} entries, stock registers "
          f"{len(functions)}, the game names {len(known)}", flush=True)
    client = Client(tables, walk_all(args.player, {func for _, funcs in tables for func in funcs}))
    side = Side(functions, dict(groups), walk_all(args.stock, set(functions.values())))
    kept = players.read_solved(args.keep, player.stamp) if args.keep else {}
    kept = {real: name for real, name in kept.items() if name in client.func and name not in known}
    return shapes, player, side, client, known, inlined, kept


def solve(args):
    args.keep = args.output if Path(args.output).exists() else None
    shapes, player, side, client, known, inlined, named = load(args)
    if named:
        print(f"{len(named)} names kept from {args.output}")
    if args.before:
        before = read_before(*args.before)
        start = len(named)
        print(f"comparing with the client before, which has {len(before.functions)} names", flush=True)
        with Crew(shapes, before, client) as crew:
            place(before, client, known, named)
            rounds(crew, known, named)
            # What one of the two names gives the other more to go by
            while place(before, client, known, named):
                rounds(crew, known, named)
        print(f"{len(named) - start} names carried over")
    start = len(named)
    print("comparing with the stock player", flush=True)
    with Crew(shapes, side, client) as crew:
        rounds(crew, known, named)
        review(crew, known, named)
    print(f"{len(named) - start} names found, {len(known) + len(named)} of {len(side.functions)} stock icalls have one now")
    players.write_solved(args.output, player.stamp, {**named, **{real: name for name, real in inlined.items()}})
    everything = {**{real: name for name, real in known.items()}, **named}
    Path(args.all).write_text("".join(f"{real}\t{name}\n" for real, name in sorted(everything.items())), encoding="utf-8")
    print(f"wrote {args.output} and {args.all}")


def check(args):
    shapes, _, side, client, known, _, kept = load(args)
    # The names the game gives are certain, so they say most when they are the ones that are hidden
    everything = {**{real: name for name, real in known.items() if real in side.functions}, **kept}
    found = wrong = 0
    with Crew(shapes, side, client) as crew:
        for part, (hidden, scores) in enumerate(in_parts(crew, {}, everything), start=1):
            again = dict(pick(scores, side, client))
            back = [real for real in again if real in hidden]
            bad = [real for real in back if client.func[again[real]] != client.func[hidden[real]]]
            found, wrong = found + len(back), wrong + len(bad)
            print(f"part {part}: {len(hidden)} names hidden, {len(back)} found again, {len(bad)} on another function", flush=True)
            for real in bad:
                print(f"  {real}{'' if real in kept else ', which the game names'}")
    print(f"{found} of {len(everything)} names found again, {wrong} on another function")


def locate(args):
    shapes, _, side, client, known, _, kept = load(args)
    everything = {real: name for name, real in known.items()} | kept
    with Crew(shapes, side, client) as crew:
        scores = compare(crew, known, kept)
    for real in args.icalls:
        print(f"\n{real}, {len(real)} characters")
        if real in everything:
            print(f"  has a name, {everything[real]}")
        elif real not in side.functions:
            print("  the stock player does not register it")
        for (value, fields), name in sorted(((v, name) for (r, name), v in scores.items() if r == real), reverse=True)[:8]:
            rivals = sorted(((v, r) for (r, n), v in scores.items() if n == name and r != real), reverse=True)[:2]
            print(f"  {value:.2f}, fields {fields:.2f}  {name}  {client.func[name]:#x}" + "".join(f", {v[0]:.2f} for {r}" for v, r in rivals))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in (solve, check, locate):
        p = commands.add_parser(command.__name__)
        for name in ("player", "stock", "assembly", "names", "signatures"):
            p.add_argument(name)
        if command is solve:
            p.add_argument("--before", nargs=2, metavar=("PLAYER", "ICALLS"))
            p.add_argument("-o", "--output", required=True)
            p.add_argument("--all", required=True)
        else:
            p.add_argument("--keep")
        if command is locate:
            p.add_argument("icalls", nargs="+")
        p.set_defaults(run=command)
    args = parser.parse_args()
    return args.run(args)


if __name__ == "__main__":
    sys.exit(main())
