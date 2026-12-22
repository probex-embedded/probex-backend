// SPDX-License-Identifier: BSD-3-Clause

use std::{
    collections::BTreeMap,
    fs,
    path::{Component, Path, PathBuf},
    time::Duration,
};

#[derive(Clone, Default)]
pub struct Inputs {
    pub device: String,
    pub support: Option<PathBuf>,
    pub image: Option<PathBuf>,
    pub swd_targets: BTreeMap<u32, u32>,
    pub jtag_ir: Vec<u8>,
    pub algorithms: Vec<(String, super::flm::Loader)>,
    /// Maximum wait for an interactive DFP query. None keeps the 120 s default.
    pub query_timeout: Option<Duration>,
}

#[derive(Default)]
pub(super) struct Files {
    pub(super) inputs: Inputs,
    scratch: Option<tempfile::TempDir>,
}

impl Files {
    pub(super) fn algorithm(&self, path: &str) -> Result<Option<super::flm::Loader>, String> {
        let requested = path
            .strip_prefix("$S:")
            .or_else(|| path.strip_prefix("$S"))
            .unwrap_or(path)
            .trim_start_matches(['/', '\\'])
            .replace('\\', "/")
            .to_ascii_lowercase();
        if requested.is_empty() || requested.split('/').any(|part| part == "..") {
            return Err("DFP Flash algorithm path is invalid".into());
        }
        let exact = self
            .inputs
            .algorithms
            .iter()
            .filter(|(name, _)| {
                name == &requested
                    || name
                        .strip_suffix(&requested)
                        .is_some_and(|prefix| prefix.ends_with('/'))
            })
            .collect::<Vec<_>>();
        let basename = requested.rsplit('/').next().unwrap();
        let alternatives: Vec<_> = self
            .inputs
            .algorithms
            .iter()
            .filter(|(name, _)| name.rsplit('/').next() == Some(basename))
            .collect();
        match if exact.is_empty() {
            &alternatives
        } else {
            &exact
        }
        .as_slice()
        {
            [] => Ok(None),
            [entry] => Ok(Some(entry.1.clone())),
            _ => Err(format!("More than one selected-device FLM matches {path}")),
        }
    }

    pub(super) fn scratch(&mut self) -> Result<&Path, String> {
        if self.scratch.is_none() {
            self.scratch = Some(
                tempfile::Builder::new()
                    .prefix("probex-dfp-")
                    .tempdir()
                    .map_err(|e| e.to_string())?,
            );
        }
        Ok(self.scratch.as_ref().unwrap().path())
    }

    pub(super) fn expand(&mut self, input: &str) -> Result<String, String> {
        let project = self.scratch()?.to_string_lossy().into_owned();
        let mut result = String::new();
        let mut chars = input.chars().peekable();
        while let Some(ch) = chars.next() {
            if matches!(ch, '$' | '#' | '%') && chars.next_if_eq(&ch).is_some() {
                result.push(ch);
                continue;
            }
            let Some(key) = chars
                .peek()
                .copied()
                .filter(|_| matches!(ch, '$' | '#' | '%'))
            else {
                result.push(ch);
                continue;
            };
            let replacement = match (ch, key) {
                ('$', 'P') => project.clone(),
                ('#', 'P') => Path::new(&project)
                    .join(
                        self.inputs
                            .image
                            .as_deref()
                            .and_then(Path::file_stem)
                            .unwrap_or_else(|| std::ffi::OsStr::new(&self.inputs.device)),
                    )
                    .to_string_lossy()
                    .into_owned(),
                ('$', 'S') => self
                    .inputs
                    .support
                    .as_deref()
                    .ok_or("Select a DFP support directory")?
                    .to_string_lossy()
                    .into_owned(),
                ('$', 'D') => self.inputs.device.clone(),
                ('$', 'L') => self
                    .inputs
                    .image
                    .as_deref()
                    .and_then(Path::parent)
                    .ok_or("No firmware image is selected")?
                    .to_string_lossy()
                    .into_owned(),
                ('%', 'L') => self
                    .inputs
                    .image
                    .as_deref()
                    .ok_or("No firmware image is selected")?
                    .to_string_lossy()
                    .into_owned(),
                _ => {
                    result.push(ch);
                    continue;
                }
            };
            chars.next();
            if chars.next_if_eq(&':').is_some() && matches!((ch, key), ('$', 'P' | 'S' | 'L')) {
                result.push_str(&replacement);
                if !replacement.ends_with(['/', '\\']) {
                    result.push(std::path::MAIN_SEPARATOR);
                }
            } else {
                result.push_str(&replacement);
            }
        }
        Ok(result)
    }

    pub(super) fn path(&mut self, input: &str, writable: bool) -> Result<PathBuf, String> {
        let expanded = PathBuf::from(self.expand(input)?);
        if expanded
            .components()
            .any(|part| part == Component::ParentDir)
        {
            return Err("DFP paths cannot traverse parent directories".into());
        }
        let scratch = self.scratch()?.to_owned();
        let path = if expanded.is_absolute() {
            expanded
        } else {
            scratch.join(expanded)
        };
        let resolved = resolve_existing_prefix(&path)?;
        let scratch = fs::canonicalize(scratch).map_err(|e| e.to_string())?;
        if resolved.starts_with(&scratch) {
            return Ok(resolved);
        }
        if !writable {
            if let Some(root) = &self.inputs.support {
                let root = fs::canonicalize(root).map_err(|e| e.to_string())?;
                if resolved.starts_with(root) {
                    return Ok(resolved);
                }
            }
            if let Some(image) = &self.inputs.image {
                if fs::canonicalize(image).ok().as_ref() == Some(&resolved) {
                    return Ok(resolved);
                }
            }
        }
        Err(format!(
            "DFP path is outside the selected resources or session workspace: {input}"
        ))
    }
}

fn resolve_existing_prefix(path: &Path) -> Result<PathBuf, String> {
    match fs::canonicalize(path) {
        Ok(resolved) => Ok(resolved),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
                return Err(format!(
                    "DFP path contains a broken symbolic link: {}",
                    path.display()
                ));
            }
            let parent = path.parent().ok_or_else(|| error.to_string())?;
            let name = path.file_name().ok_or_else(|| error.to_string())?;
            Ok(resolve_existing_prefix(parent)?.join(name))
        }
        Err(error) => Err(error.to_string()),
    }
}
