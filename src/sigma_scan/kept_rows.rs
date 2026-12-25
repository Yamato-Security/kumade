// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5
//! Output rows of the requests that correlations may report. A busy server can log millions
//! of base-rule matches, such as failed logons during a password spray, so the rows wait in
//! a temporary file beside the results until the correlations have been evaluated.
use anyhow::{Context, Result};
use serde_json::{Map, Value};
use std::{
    fs::File,
    io::{BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

pub(super) struct KeptRows {
    // The optional collection report has a bounded, in-memory input. Never
    // spill a second plaintext copy of a request to disk while acquiring it.
    memory: Option<Vec<Vec<u8>>>,
    dir: PathBuf,
    file: Option<BufWriter<File>>,
    /// Whether a read moved the file position away from the end.
    reading: bool,
    /// The end offset of each row in the file.
    ends: Vec<u64>,
    /// The URI stem of each row, which a correlation can compare before rows are read back.
    stems: Vec<Box<str>>,
}

impl KeptRows {
    /// Rows go to a temporary file in `dir` that is deleted when it closes. On Unix the file
    /// has no name; on Windows it is visible until then.
    pub fn new(dir: &Path) -> Self {
        Self {
            memory: None,
            dir: dir.to_owned(),
            file: None,
            reading: false,
            ends: Vec::new(),
            stems: Vec::new(),
        }
    }

    pub fn in_memory() -> Self {
        Self {
            memory: Some(Vec::new()),
            ..Self::new(Path::new(""))
        }
    }

    pub fn push(&mut self, row: &Map<String, Value>) -> Result<usize> {
        let data = serde_json::to_vec(row)?;
        let end = self.ends.last().copied().unwrap_or(0) + data.len() as u64;
        if let Some(memory) = &mut self.memory {
            anyhow::ensure!(
                end <= super::report::MAX_BYTES as u64,
                "Sigma correlation limit reached. Run sigma-scan on the saved logs."
            );
            memory.push(data);
        } else {
            let file = match &mut self.file {
                Some(file) => file,
                None => self.file.insert(BufWriter::new(
                    tempfile::tempfile_in(&self.dir)
                        .context("Creating a temporary file for Sigma correlations")?,
                )),
            };
            if self.reading {
                file.get_mut().seek(SeekFrom::End(0))?;
                self.reading = false;
            }
            file.write_all(&data)
                .context("Writing a temporary file for Sigma correlations")?;
        }
        self.ends.push(end);
        self.stems.push(
            row.get("URIStem")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .into(),
        );
        Ok(self.stems.len() - 1)
    }

    pub fn stem(&self, row: usize) -> &str {
        &self.stems[row]
    }

    /// Read back one row. Reading rows in increasing order reads the file once.
    pub fn row(&mut self, row: usize) -> Result<Map<String, Value>> {
        if let Some(memory) = &self.memory {
            return Ok(serde_json::from_slice(&memory[row])?);
        }
        let start = row.checked_sub(1).map_or(0, |i| self.ends[i]);
        let file = self
            .file
            .as_mut()
            .context("No Sigma correlation rows were kept")?;
        file.flush()?;
        self.reading = true;
        let file = file.get_mut();
        file.seek(SeekFrom::Start(start))?;
        let mut data = vec![0; usize::try_from(self.ends[row] - start)?];
        file.read_exact(&mut data)
            .context("Reading a temporary file for Sigma correlations")?;
        Ok(serde_json::from_slice(&data)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rows_come_back_unchanged_in_any_order() {
        let dir = tempfile::tempdir().unwrap();
        let mut kept = KeptRows::new(dir.path());
        let rows: Vec<Map<String, Value>> = (0..3)
            .map(|i| {
                json!({"URIStem": format!("/p{i}"), "SourceLine": i, "Fields": {"x": "ü"}})
                    .as_object()
                    .unwrap()
                    .clone()
            })
            .collect();
        for (i, row) in rows.iter().enumerate() {
            assert_eq!(kept.push(row).unwrap(), i);
        }
        assert_eq!(kept.stem(1), "/p1");
        for i in [2, 0, 1, 1] {
            assert_eq!(kept.row(i).unwrap(), rows[i]);
        }
        // A row added after reading goes to the end, not over the rows read.
        assert_eq!(kept.push(&rows[0]).unwrap(), 3);
        assert_eq!(kept.row(3).unwrap(), rows[0]);
        assert_eq!(kept.row(2).unwrap(), rows[2]);
        // Nothing is left beside the results once the rows are no longer needed.
        drop(kept);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
