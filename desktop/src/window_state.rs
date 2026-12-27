use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const DEFAULT_WIDTH: f64 = 1280.0;
pub const DEFAULT_HEIGHT: f64 = 840.0;
pub const MIN_WIDTH: f64 = 860.0;
pub const MIN_HEIGHT: f64 = 600.0;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WindowGeometry {
    pub width: f64,
    pub height: f64,
    #[serde(default)]
    pub x: Option<f64>,
    #[serde(default)]
    pub y: Option<f64>,
    #[serde(default)]
    pub maximized: bool,
}

impl Default for WindowGeometry {
    fn default() -> Self {
        Self {
            width: DEFAULT_WIDTH,
            height: DEFAULT_HEIGHT,
            x: None,
            y: None,
            maximized: false,
        }
    }
}

impl WindowGeometry {
    pub fn clamped(mut self) -> Self {
        if !self.width.is_finite() || self.width < MIN_WIDTH {
            self.width = DEFAULT_WIDTH;
        }
        if !self.height.is_finite() || self.height < MIN_HEIGHT {
            self.height = DEFAULT_HEIGHT;
        }
        self.width = self.width.clamp(MIN_WIDTH, 3840.0);
        self.height = self.height.clamp(MIN_HEIGHT, 2400.0);
        if self.x.is_some_and(|v| !v.is_finite() || v.abs() > 20000.0) {
            self.x = None;
        }
        if self.y.is_some_and(|v| !v.is_finite() || v.abs() > 20000.0) {
            self.y = None;
        }
        self
    }
}

pub fn state_file_path() -> PathBuf {
    mavltbackup::platform::default_data_dir().join("desktop-window.json")
}

pub fn load_geometry_from(path: &Path) -> WindowGeometry {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return WindowGeometry::default();
    };
    serde_json::from_str::<WindowGeometry>(&raw)
        .unwrap_or_default()
        .clamped()
}

pub fn save_geometry_to(path: &Path, geom: &WindowGeometry) {
    let clean = geom.clone().clamped();
    if let Some(parent) = path.parent() {
        let _ = mavltbackup::platform::create_private_dir_all(parent);
    }
    if let Ok(bytes) = serde_json::to_vec_pretty(&clean) {
        let _ = mavltbackup::platform::write_private_atomic(path, &bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamps_invalid_and_tiny_window_dimensions() {
        let g = WindowGeometry {
            width: 120.0,
            height: f64::NAN,
            x: Some(99999.0),
            y: Some(120.0),
            maximized: false,
        }
        .clamped();
        assert_eq!(g.width, DEFAULT_WIDTH);
        assert_eq!(g.height, DEFAULT_HEIGHT);
        assert_eq!(g.x, None);
        assert_eq!(g.y, Some(120.0));
    }

    #[test]
    fn round_trips_geometry_json_safely() {
        let dir =
            std::env::temp_dir().join(format!("mavltbackup-win-state-test-{}", std::process::id()));
        let path = dir.join("desktop-window.json");
        let saved = WindowGeometry {
            width: 1440.0,
            height: 920.0,
            x: Some(80.0),
            y: Some(60.0),
            maximized: false,
        };
        save_geometry_to(&path, &saved);
        assert_eq!(load_geometry_from(&path), saved);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
