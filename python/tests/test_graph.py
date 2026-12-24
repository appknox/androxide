"""`androxide.ReverseGraph`: labels reaching sinks, against hand-made graphs
and against a plain search per sink on seeded random ones."""

import random
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

import androxide


def u32s(values):
    return b"".join(v.to_bytes(4, "little") for v in values)


def predecessors_of(nodes, edges):
    preds = [[] for _ in range(nodes)]
    for source, target in edges:
        preds[target].append(source)
    return preds


def graph(nodes, edges, labels):
    """A ReverseGraph from forward edges (from, to) and (node, label) pairs."""
    offsets, flat = [0], []
    for preds in predecessors_of(nodes, edges):
        flat += preds
        offsets.append(len(flat))
    return androxide.ReverseGraph(u32s(offsets), u32s(flat), u32s(n for n, _ in labels), u32s(k for _, k in labels))


def ids(g, sinks):
    """labels_reaching() as one set of label ids per sink."""
    out = g.labels_reaching(sinks)
    assert all(type(b) is bytes and len(b) == (g.label_count + 7) // 8 for b in out)
    return [{k for k in range(len(b) * 8) if int.from_bytes(b, "little") >> k & 1} for b in out]


def slow_ids(nodes, edges, labels, sinks):
    """The same answer from one depth-first search per sink."""
    preds = predecessors_of(nodes, edges)
    out = []
    for sink in sinks:
        seen, stack = set(), [sink]
        while stack:
            node = stack.pop()
            if node not in seen:
                seen.add(node)
                stack += preds[node]
        out.append({k for n, k in labels if n in seen})
    return out


def test_empty_graph():
    g = androxide.ReverseGraph(u32s([0]), b"", b"", b"")
    assert (g.node_count, g.edge_count, g.label_count) == (0, 0, 0)
    assert g.labels_reaching([]) == []


def test_no_sinks():
    assert graph(2, [(0, 1)], [(0, 0)]).labels_reaching([]) == []


def test_no_labels():
    assert graph(2, [(0, 1)], []).labels_reaching([0, 1, 1]) == [b"", b"", b""]


def test_sink_reaches_itself():
    assert ids(graph(2, [], [(0, 0), (1, 1)]), [1, 0]) == [{1}, {0}]


def test_chain():
    g = graph(4, [(0, 1), (1, 2), (2, 3)], [(n, n) for n in range(4)])
    assert (g.node_count, g.edge_count, g.label_count) == (4, 3, 4)
    assert ids(g, [3, 0, 2]) == [{0, 1, 2, 3}, {0}, {0, 1, 2}]


def test_cycle():
    g = graph(4, [(0, 1), (1, 2), (2, 0), (2, 3), (3, 3)], [(1, 0), (3, 1)])
    assert ids(g, [0, 1, 2, 3]) == [{0}, {0}, {0}, {0, 1}]


def test_diamond_with_duplicate_edges_and_sinks():
    g = graph(5, [(0, 1), (0, 1), (0, 2), (1, 3), (2, 3), (2, 3)], [(0, 0), (2, 1), (4, 2)])
    assert ids(g, [3, 3, 1, 3]) == [{0, 1}, {0, 1}, {0}, {0, 1}]


def test_several_labels_per_node_and_bit_order():
    g = graph(3, [(0, 2)], [(0, 0), (0, 7), (0, 8), (0, 8), (1, 7), (1, 20), (2, 16)])
    assert g.label_count == 21
    assert g.labels_reaching([2, 1]) == [bytes([0b10000001, 1, 1]), bytes([0b10000000, 0, 0b10000])]


@pytest.mark.parametrize("count", [1, 63, 64, 65, 128, 130])
def test_sink_counts_around_a_full_pass(count):
    g = graph(130, [(n - 1, n) for n in range(1, 130)], [(n, n) for n in range(130)])
    sinks = list(reversed(range(count)))
    assert ids(g, sinks) == [set(range(s + 1)) for s in sinks]


@pytest.mark.parametrize("seed", range(60))
def test_random_graphs_match_one_search_per_sink(seed):
    rng = random.Random(seed)
    nodes = rng.randint(1, 120)
    edges = [(rng.randrange(nodes), rng.randrange(nodes)) for _ in range(rng.randrange(nodes * 3))]
    labels = [(rng.randrange(nodes), rng.randrange(50)) for _ in range(rng.randrange(80))]
    sinks = [rng.randrange(nodes) for _ in range(rng.randrange(200))]
    assert ids(graph(nodes, edges, labels), sinks) == slow_ids(nodes, edges, labels, sinks)


def test_threads_can_share_a_graph():
    rng = random.Random(1)
    nodes = 3000
    edges = [(rng.randrange(nodes), rng.randrange(nodes)) for _ in range(nodes * 2)]
    g = graph(nodes, edges, [(n, n) for n in range(0, nodes, 7)])
    sinks = [rng.randrange(nodes) for _ in range(200)]
    want = g.labels_reaching(sinks)
    with ThreadPoolExecutor(4) as pool:
        assert all(got == want for got in pool.map(g.labels_reaching, [sinks] * 16))


def test_search_releases_the_gil():
    """Another thread runs during the search, not only once it is over."""
    nodes = 1_000_000
    last = (nodes - 1).to_bytes(4, "little")
    offsets = u32s(range(nodes + 1))
    chain = offsets[4:-4] + last  # node n's predecessor is n + 1
    g = androxide.ReverseGraph(offsets, chain, u32s([0]), u32s([0]))
    start, ran = threading.Event(), []
    thread = threading.Thread(target=lambda: (start.wait(), ran.append(1)))
    interval = sys.getswitchinterval()
    sys.setswitchinterval(1000)  # so only a released GIL lets the thread in
    try:
        thread.start()
        time.sleep(0.05)
        start.set()
        g.labels_reaching([0] * 64)
        assert ran
    finally:
        sys.setswitchinterval(interval)
        start.set()
        thread.join()


@pytest.mark.parametrize("position, name", list(enumerate(["offsets", "predecessors", "label_nodes", "label_ids"])))
def test_byte_length_not_a_multiple_of_4(position, name):
    args = [u32s([0, 1]), u32s([0]), u32s([0]), u32s([0])]
    args[position] += b"\0"
    with pytest.raises(ValueError, match=f"{name} is .* not a multiple of 4"):
        androxide.ReverseGraph(*args)


@pytest.mark.parametrize(
    "offsets, predecessors, label_nodes, label_ids, message",
    [
        ([], [], [], [], "offsets is empty"),
        ([1, 1], [0], [], [], "must start at 0, not 1"),
        ([0, 2, 1], [0], [], [], "decrease from 2 to 1 at entry 2"),
        ([0, 1], [0, 0], [], [], "end at 1 but there are 2"),
        ([0, 2], [0], [], [], "end at 2 but there are 1"),
        ([0, 1], [1], [], [], "predecessor 1 at entry 0 is out of range for 1 nodes"),
        ([0, 0], [], [0, 2**32 - 1], [0, 0], "label node 4294967295 at entry 1 is out of range"),
        ([0, 0], [], [0], [], "label_nodes has 1 entries but label_ids has 0"),
        ([0, 0], [], [0], [2**24], "label id 16777216 is too large"),
        ([0, 0], [], [0], [2**32 - 1], "label id 4294967295 is too large"),
    ],
)
def test_inconsistent_arrays(offsets, predecessors, label_nodes, label_ids, message):
    with pytest.raises(ValueError, match=message):
        androxide.ReverseGraph(u32s(offsets), u32s(predecessors), u32s(label_nodes), u32s(label_ids))


@pytest.mark.parametrize("sink", [2, 2**32 - 1, 2**32, 2**200, -1])
def test_sink_out_of_range(sink):
    with pytest.raises(ValueError, match=f"sink {sink} .*out of range"):
        graph(2, [], [(0, 0)]).labels_reaching([0, sink])


def test_wrong_types():
    g = graph(1, [], [])
    with pytest.raises(TypeError):
        g.labels_reaching(["0"])
    with pytest.raises(TypeError):
        androxide.ReverseGraph([0], b"", b"", b"")
