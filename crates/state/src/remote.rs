//! Each user's own choices for a remote screen (RDP, VNC).

use asya_connect_settings::Picture;
use rusqlite::{OptionalExtension, Row, params};

use crate::error::StateError;
use crate::store::{Store, connection_bytes, from_word, kept_path, path_from, source_bytes};
use crate::values::{
    ChosenMonitors, ConnectionKey, FrameLimit, Monitors, RemoteOverrides, SharedFolder, VncColors,
};

impl Store {
    /// One user's own choices for a remote screen; none when none were saved.
    pub fn remote_overrides(&self, key: ConnectionKey) -> Result<RemoteOverrides, StateError> {
        self.read(|tx| {
            let found = tx
                .query_row(
                    "SELECT picture, frame_limit, wallpaper, window_contents, animations, shadows,
                            monitors, monitor_names, shared_folder, shared_read_only, colors,
                            draw_pointer
                     FROM remote_overrides WHERE source = ?1 AND connection = ?2",
                    params![source_bytes(key.source), connection_bytes(key.connection)],
                    remote_from,
                )
                .optional()?;
            Ok(found.unwrap_or_default())
        })
    }

    /// Saves one user's own choices for a remote screen; none at all removes them.
    ///
    /// Waits for the disk: the other side may only read a folder now that it could change, or has none
    /// any more, and a power cut must not give it back.
    pub fn save_remote_overrides(
        &self,
        key: ConnectionKey,
        overrides: &RemoteOverrides,
    ) -> Result<(), StateError> {
        let (source, connection) = (source_bytes(key.source), connection_bytes(key.connection));
        let (monitors, names) = match &overrides.monitors {
            None => (None, None),
            Some(Monitors::One) => (Some("one"), None),
            Some(Monitors::All) => (Some("all"), None),
            Some(Monitors::Chosen(chosen)) => {
                // No name holds a line break.
                let names: Vec<&str> = chosen.names().iter().map(String::as_str).collect();
                (Some("chosen"), Some(names.join("\n")))
            }
        };
        let (folder, read_only) = match &overrides.shared_folder {
            None => (None, None),
            Some(shared) => (Some(kept_path(&shared.folder)?), Some(shared.read_only)),
        };
        self.write_on_disk(|tx| {
            if overrides.is_empty() {
                tx.execute(
                    "DELETE FROM remote_overrides WHERE source = ?1 AND connection = ?2",
                    params![source, connection],
                )?;
                return Ok(());
            }
            tx.execute(
                "INSERT OR REPLACE INTO remote_overrides
                 (source, connection, picture, frame_limit, wallpaper, window_contents, animations,
                  shadows, monitors, monitor_names, shared_folder, shared_read_only, colors,
                  draw_pointer)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                params![
                    source,
                    connection,
                    overrides.picture.map(Picture::word),
                    overrides.frame_limit.map(FrameLimit::per_second),
                    overrides.wallpaper,
                    overrides.window_contents,
                    overrides.animations,
                    overrides.shadows,
                    monitors,
                    names,
                    folder,
                    read_only,
                    overrides.colors.map(colors_word),
                    overrides.draw_pointer,
                ],
            )?;
            Ok(())
        })
    }
}

fn remote_from(row: &Row<'_>) -> rusqlite::Result<RemoteOverrides> {
    let text = |at: usize| row.get::<_, Option<String>>(at);
    let (monitors, names) = (text(6)?, text(7)?);
    let folder = row.get::<_, Option<Vec<u8>>>(8)?.and_then(path_from);
    let read_only: Option<bool> = row.get(9)?;
    Ok(RemoteOverrides {
        picture: from_word(text(0)?, Picture::ALL, Picture::word),
        frame_limit: match row.get::<_, Option<i64>>(1)? {
            Some(30) => Some(FrameLimit::Thirty),
            Some(15) => Some(FrameLimit::Fifteen),
            _ => None,
        },
        wallpaper: row.get(2)?,
        window_contents: row.get(3)?,
        animations: row.get(4)?,
        shadows: row.get(5)?,
        monitors: match (monitors.as_deref(), names) {
            (Some("one"), _) => Some(Monitors::One),
            (Some("all"), _) => Some(Monitors::All),
            (Some("chosen"), Some(names)) => {
                let chosen = ChosenMonitors::new(names.split('\n').map(str::to_owned));
                chosen.ok().map(Monitors::Chosen)
            }
            _ => None,
        },
        shared_folder: folder.map(|folder| SharedFolder {
            folder,
            // The schema has both or none; without it, the narrower.
            read_only: read_only.unwrap_or(true),
        }),
        colors: from_word(text(10)?, &[VncColors::All, VncColors::Few], colors_word),
        draw_pointer: row.get(11)?,
    })
}

const fn colors_word(colors: VncColors) -> &'static str {
    match colors {
        VncColors::All => "all",
        VncColors::Few => "256",
    }
}
