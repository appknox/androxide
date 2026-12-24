//! `ReverseGraph`: which labelled nodes of a directed graph reach which
//! sinks. The arrays come in as raw little-endian u32 bytes, which Python's
//! `array("I").tobytes()` gives without an object per number.

use pyo3::exceptions::{PyOverflowError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use androxide_core::graph::ReverseGraph as CoreGraph;

/// The u32 values in `bytes`; `name` is the argument an error names.
fn u32s(name: &str, bytes: &[u8]) -> anyhow::Result<Vec<u32>> {
    let (values, rest) = bytes.as_chunks::<4>();
    anyhow::ensure!(rest.is_empty(), "{name} is {} bytes long, not a multiple of 4", bytes.len());
    Ok(values.iter().map(|v| u32::from_le_bytes(*v)).collect())
}

/// A sink id. One that no u32 can hold is out of range like any other, so it
/// is a ValueError too, not an OverflowError.
fn sink_id(sink: &Bound<'_, PyAny>) -> PyResult<u32> {
    sink.extract().map_err(|e: PyErr| {
        if e.is_instance_of::<PyOverflowError>(sink.py()) {
            PyValueError::new_err(format!("sink {sink} is out of range"))
        } else {
            e
        }
    })
}

/// A directed graph stored as each node's predecessors, with labels on some
/// nodes. Immutable, so threads can share one.
#[pyclass(frozen, module = "androxide")]
struct ReverseGraph {
    graph: CoreGraph,
}

#[pymethods]
impl ReverseGraph {
    /// Each argument is the bytes of little-endian u32 values. `offsets` has
    /// node_count + 1 of them: node n's predecessors are
    /// `predecessors[offsets[n]:offsets[n + 1]]`. `label_nodes[i]` carries
    /// label `label_ids[i]`; a node may carry several labels and a label may
    /// be on several nodes. Number labels from 0 without big gaps: a result has
    /// a bit per possible id, and ids from 2**24 are refused. Raises ValueError
    /// when the arrays don't fit together.
    #[new]
    fn new(py: Python<'_>, offsets: &[u8], predecessors: &[u8], label_nodes: &[u8], label_ids: &[u8]) -> PyResult<Self> {
        let graph = py
            .detach(|| {
                CoreGraph::new(
                    u32s("offsets", offsets)?,
                    u32s("predecessors", predecessors)?,
                    u32s("label_nodes", label_nodes)?,
                    u32s("label_ids", label_ids)?,
                )
            })
            .map_err(crate::err)?;
        Ok(ReverseGraph { graph })
    }

    /// One bitset per sink, in the order given: label k is set when a node
    /// carrying k can reach the sink (a sink reaches itself), and is
    /// `int.from_bytes(bitset, "little") >> k & 1`. Every bitset is
    /// ceil(label_count / 8) bytes long. Raises ValueError for a sink that is
    /// not a node. Releases the GIL while it works.
    fn labels_reaching<'py>(&self, py: Python<'py>, sinks: Vec<Bound<'py, PyAny>>) -> PyResult<Vec<Bound<'py, PyBytes>>> {
        let sinks = sinks.iter().map(sink_id).collect::<PyResult<Vec<u32>>>()?;
        let sets = py.detach(|| self.graph.labels_reaching(&sinks)).map_err(crate::err)?;
        Ok(sets.into_iter().map(|set| PyBytes::new(py, &set)).collect())
    }

    #[getter]
    fn node_count(&self) -> usize {
        self.graph.node_count()
    }

    #[getter]
    fn edge_count(&self) -> usize {
        self.graph.edge_count()
    }

    /// One more than the highest label id, or 0 without labels.
    #[getter]
    fn label_count(&self) -> usize {
        self.graph.label_count()
    }
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<ReverseGraph>()
}
