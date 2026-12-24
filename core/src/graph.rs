//! Which labels reach which sinks in a directed graph.
//!
//! The graph is given backwards, as each node's predecessors in one flat
//! array (compressed sparse rows), so a walk starts at the sinks and visits
//! only the nodes that can reach one. Up to 64 sinks share a walk: every node
//! holds a 64-bit mask of the sinks it is known to reach.

use std::collections::VecDeque;

use anyhow::{Result, bail, ensure};

/// Sinks handled by one walk: the bits of a node's mask.
const SINKS_PER_PASS: usize = u64::BITS as usize;

/// Label ids must be below this. Every sink gets a bit per possible label, so
/// one stray huge id would otherwise ask for up to 512 MB per sink.
const MAX_LABELS: usize = 1 << 24;

/// A graph stored as predecessor lists, with labels on some of its nodes.
/// Everything is checked in [`ReverseGraph::new`], so a walk can't go out of
/// range.
#[derive(Debug)]
pub struct ReverseGraph {
    /// Predecessors of node `n`: `predecessors[offsets[n]..offsets[n + 1]]`.
    offsets: Vec<u32>,
    predecessors: Vec<u32>,
    /// `label_nodes[i]` carries label `label_ids[i]`.
    label_nodes: Vec<u32>,
    label_ids: Vec<u32>,
    label_count: usize,
}

/// Working memory of a walk, reused from one pass to the next.
struct Walk {
    /// Per node, the sinks of this pass it reaches.
    masks: Vec<u64>,
    /// Whether the node is in `queue`, which so never exceeds the node count.
    queued: Vec<bool>,
    queue: VecDeque<u32>,
}

impl Walk {
    fn new(node_count: usize) -> Self {
        Walk { masks: vec![0; node_count], queued: vec![false; node_count], queue: VecDeque::new() }
    }

    /// Add `mask` to a node's, queueing the node if that told it anything new.
    fn add(&mut self, node: u32, mask: u64) {
        let i = node as usize;
        let grown = self.masks[i] | mask;
        if grown == self.masks[i] {
            return;
        }
        self.masks[i] = grown;
        if !self.queued[i] {
            self.queued[i] = true;
            self.queue.push_back(node);
        }
    }
}

impl ReverseGraph {
    /// Checks the arrays against each other; an error says which is wrong.
    pub fn new(offsets: Vec<u32>, predecessors: Vec<u32>, label_nodes: Vec<u32>, label_ids: Vec<u32>) -> Result<Self> {
        check_offsets(&offsets, predecessors.len())?;
        let node_count = offsets.len() - 1;
        check_nodes("predecessor", &predecessors, node_count)?;
        ensure!(
            label_nodes.len() == label_ids.len(),
            "label_nodes has {} entries but label_ids has {}",
            label_nodes.len(),
            label_ids.len()
        );
        check_nodes("label node", &label_nodes, node_count)?;
        let label_count = label_ids.iter().max().map_or(0, |&id| id as usize + 1);
        ensure!(label_count <= MAX_LABELS, "label id {} is too large; ids must be below {MAX_LABELS}", label_count - 1);
        Ok(ReverseGraph { offsets, predecessors, label_nodes, label_ids, label_count })
    }

    pub fn node_count(&self) -> usize {
        self.offsets.len() - 1
    }

    pub fn edge_count(&self) -> usize {
        self.predecessors.len()
    }

    /// One more than the highest label id, or 0 without labels.
    pub fn label_count(&self) -> usize {
        self.label_count
    }

    /// For each sink, in order, a bitset of the labels carried by any node
    /// that can reach it (the sink itself included). Label `k` is bit `k % 8`
    /// of byte `k / 8`. Fails if a sink is not a node.
    pub fn labels_reaching(&self, sinks: &[u32]) -> Result<Vec<Vec<u8>>> {
        check_nodes("sink", sinks, self.node_count())?;
        let mut out = vec![vec![0u8; self.label_count.div_ceil(8)]; sinks.len()];
        if self.label_count == 0 || sinks.is_empty() {
            return Ok(out);
        }
        let mut walk = Walk::new(self.node_count());
        for (sinks, out) in sinks.chunks(SINKS_PER_PASS).zip(out.chunks_mut(SINKS_PER_PASS)) {
            self.run_pass(&mut walk, sinks);
            self.collect_labels(&walk.masks, out);
        }
        Ok(out)
    }

    /// Fill `walk.masks` for at most 64 sinks; sink `i` is bit `i`.
    fn run_pass(&self, walk: &mut Walk, sinks: &[u32]) {
        // The queue drains, so `queued` is all false again after every pass.
        walk.masks.fill(0);
        for (bit, &sink) in sinks.iter().enumerate() {
            walk.add(sink, 1 << bit);
        }
        while let Some(node) = walk.queue.pop_front() {
            let n = node as usize;
            walk.queued[n] = false;
            let mask = walk.masks[n];
            for &p in &self.predecessors[self.offsets[n] as usize..self.offsets[n + 1] as usize] {
                walk.add(p, mask);
            }
        }
    }

    /// Set each label in the bitset of every sink its nodes reach.
    fn collect_labels(&self, masks: &[u64], out: &mut [Vec<u8>]) {
        for (&node, &id) in self.label_nodes.iter().zip(&self.label_ids) {
            let mut mask = masks[node as usize];
            while mask != 0 {
                out[mask.trailing_zeros() as usize][id as usize / 8] |= 1 << (id % 8);
                mask &= mask - 1;
            }
        }
    }
}

fn check_offsets(offsets: &[u32], edge_count: usize) -> Result<()> {
    let (Some(&first), Some(&last)) = (offsets.first(), offsets.last()) else {
        bail!("offsets is empty; it needs node_count + 1 entries");
    };
    ensure!(first == 0, "offsets must start at 0, not {first}");
    if let Some(i) = offsets.windows(2).position(|w| w[0] > w[1]) {
        bail!("offsets decrease from {} to {} at entry {}", offsets[i], offsets[i + 1], i + 1);
    }
    ensure!(last as usize == edge_count, "offsets end at {last} but there are {edge_count} predecessors");
    Ok(())
}

fn check_nodes(what: &str, nodes: &[u32], node_count: usize) -> Result<()> {
    if let Some(i) = nodes.iter().position(|&n| n as usize >= node_count) {
        bail!("{what} {} at entry {i} is out of range for {node_count} nodes", nodes[i]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A graph from forward edges `(from, to)` and `(node, label)` pairs.
    fn graph(nodes: usize, edges: &[(u32, u32)], labels: &[(u32, u32)]) -> ReverseGraph {
        let mut preds = vec![Vec::new(); nodes];
        for &(from, to) in edges {
            preds[to as usize].push(from);
        }
        let mut offsets = vec![0];
        let mut flat = Vec::new();
        for p in preds {
            flat.extend(p);
            offsets.push(flat.len() as u32);
        }
        let (label_nodes, label_ids) = labels.iter().copied().unzip();
        ReverseGraph::new(offsets, flat, label_nodes, label_ids).unwrap()
    }

    /// labels_reaching() as sorted label ids.
    fn ids(g: &ReverseGraph, sinks: &[u32]) -> Vec<Vec<usize>> {
        let sets = g.labels_reaching(sinks).unwrap();
        assert!(sets.iter().all(|s| s.len() == g.label_count().div_ceil(8)));
        sets.iter().map(|s| (0..s.len() * 8).filter(|k| s[k / 8] >> (k % 8) & 1 == 1).collect()).collect()
    }

    /// The same answer from one plain depth-first search per sink.
    fn slow_ids(g: &ReverseGraph, sinks: &[u32]) -> Vec<Vec<usize>> {
        let one = |&sink: &u32| {
            let mut seen = vec![false; g.node_count()];
            let mut stack = vec![sink as usize];
            while let Some(n) = stack.pop() {
                if !std::mem::replace(&mut seen[n], true) {
                    let range = g.offsets[n] as usize..g.offsets[n + 1] as usize;
                    stack.extend(g.predecessors[range].iter().map(|&p| p as usize));
                }
            }
            let carried = g.label_nodes.iter().zip(&g.label_ids).filter(|(n, _)| seen[**n as usize]);
            let mut found: Vec<usize> = carried.map(|(_, &id)| id as usize).collect();
            found.sort_unstable();
            found.dedup();
            found
        };
        sinks.iter().map(one).collect()
    }

    fn error(offsets: &[u32], preds: &[u32], label_nodes: &[u32], label_ids: &[u32]) -> String {
        ReverseGraph::new(offsets.to_vec(), preds.to_vec(), label_nodes.to_vec(), label_ids.to_vec()).unwrap_err().to_string()
    }

    #[test]
    fn empty_inputs() {
        let empty = graph(0, &[], &[]);
        assert_eq!((empty.node_count(), empty.edge_count(), empty.label_count()), (0, 0, 0));
        assert!(empty.labels_reaching(&[]).unwrap().is_empty());
        assert!(empty.labels_reaching(&[0]).is_err());

        assert!(graph(2, &[(0, 1)], &[(0, 0)]).labels_reaching(&[]).unwrap().is_empty());
        assert_eq!(graph(2, &[(0, 1)], &[]).labels_reaching(&[0, 1]).unwrap(), vec![Vec::<u8>::new(); 2]);
    }

    #[test]
    fn follows_edges_backwards_only() {
        // 0 -> 1 -> 2 -> 3, a label on each.
        let g = graph(4, &[(0, 1), (1, 2), (2, 3)], &[(0, 0), (1, 1), (2, 2), (3, 3)]);
        assert_eq!((g.node_count(), g.edge_count(), g.label_count()), (4, 3, 4));
        assert_eq!(ids(&g, &[3, 0, 2]), [vec![0, 1, 2, 3], vec![0], vec![0, 1, 2]]);
    }

    #[test]
    fn cycle_and_self_loop() {
        // 0 -> 1 -> 2 -> 0, 2 -> 3, 3 -> 3.
        let g = graph(4, &[(0, 1), (1, 2), (2, 0), (2, 3), (3, 3)], &[(1, 0), (3, 1)]);
        assert_eq!(ids(&g, &[0, 1, 2, 3]), [vec![0], vec![0], vec![0], vec![0, 1]]);
    }

    #[test]
    fn diamond_with_duplicate_edges_and_sinks() {
        let g = graph(5, &[(0, 1), (0, 1), (0, 2), (1, 3), (2, 3), (2, 3)], &[(0, 0), (2, 1), (4, 2)]);
        assert_eq!(ids(&g, &[3, 3, 1, 3]), [vec![0, 1], vec![0, 1], vec![0], vec![0, 1]]);
    }

    #[test]
    fn several_labels_per_node_and_nodes_per_label() {
        // Ids across byte borders, one repeated pair, and unused ids between.
        let g = graph(3, &[(0, 2)], &[(0, 0), (0, 7), (0, 8), (0, 8), (1, 7), (1, 20), (2, 16)]);
        assert_eq!(g.label_count(), 21);
        assert_eq!(ids(&g, &[2, 1]), [vec![0, 7, 8, 16], vec![7, 20]]);
        assert_eq!(g.labels_reaching(&[2]).unwrap(), [vec![0b1000_0001, 1, 1]]);
    }

    #[test]
    fn sink_counts_around_a_full_pass() {
        // A chain, so that sink i is reached by labels 0..=i.
        let edges: Vec<_> = (1..130).map(|n| (n - 1, n)).collect();
        let labels: Vec<_> = (0..130).map(|n| (n, n)).collect();
        let g = graph(130, &edges, &labels);
        for count in [1, 63, 64, 65, 128, 130] {
            let sinks: Vec<u32> = (0..count).rev().collect();
            let want: Vec<Vec<usize>> = sinks.iter().map(|&s| (0..=s as usize).collect()).collect();
            assert_eq!(ids(&g, &sinks), want, "{count} sinks");
        }
    }

    #[test]
    fn rejects_inconsistent_arrays() {
        assert!(error(&[], &[], &[], &[]).contains("offsets is empty"));
        assert!(error(&[1, 1], &[0], &[], &[]).contains("must start at 0, not 1"));
        assert!(error(&[0, 2, 1], &[0], &[], &[]).contains("decrease from 2 to 1 at entry 2"));
        assert!(error(&[0, 1], &[0, 0], &[], &[]).contains("end at 1 but there are 2"));
        assert!(error(&[0, 2], &[0], &[], &[]).contains("end at 2 but there are 1"));
        assert!(error(&[0, 1], &[1], &[], &[]).contains("predecessor 1 at entry 0 is out of range for 1 nodes"));
        assert!(error(&[0, 0], &[], &[0, u32::MAX], &[0, 0]).contains("label node 4294967295 at entry 1"));
        assert!(error(&[0, 0], &[], &[0], &[]).contains("label_nodes has 1 entries but label_ids has 0"));
        assert_eq!(graph(1, &[], &[(0, (1 << 24) - 1)]).label_count(), 1 << 24);
        assert!(error(&[0, 0], &[], &[0], &[1 << 24]).contains("label id 16777216 is too large"));
        assert!(error(&[0, 0], &[], &[0], &[u32::MAX]).contains("label id 4294967295 is too large"));
        let sink = graph(2, &[], &[]).labels_reaching(&[1, 2]).unwrap_err().to_string();
        assert!(sink.contains("sink 2 at entry 1 is out of range for 2 nodes"), "{sink}");
    }

    /// Small seeded generator (xorshift64), to keep the graphs repeatable.
    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: u32) -> u32 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            ((self.0 >> 32) % u64::from(n)) as u32
        }

        fn pairs(&mut self, count: u32, a: u32, b: u32) -> Vec<(u32, u32)> {
            (0..count).map(|_| (self.below(a), self.below(b))).collect()
        }
    }

    #[test]
    fn random_graphs_match_one_search_per_sink() {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        for round in 0..300 {
            let nodes = 1 + rng.below(80);
            let edge_count = rng.below(nodes * 3);
            let edges = rng.pairs(edge_count, nodes, nodes);
            let label_count = rng.below(60);
            let labels = rng.pairs(label_count, nodes, 40);
            let sinks: Vec<u32> = (0..rng.below(150)).map(|_| rng.below(nodes)).collect();
            let g = graph(nodes as usize, &edges, &labels);
            assert_eq!(ids(&g, &sinks), slow_ids(&g, &sinks), "round {round}");
        }
    }
}
