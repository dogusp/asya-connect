//! The terminal's colour schemes by name: what the list in Settings offers, and what a name in the
//! settings file stands for. DESIGN, "The terminal's colour schemes", has the values, their reasons
//! and where those of others come from; a test compares this module with its table.
//!
//! The worker draws nothing but text, so it gets a scheme's [`Palette`] alone. The colours of the
//! selection belong to the window, which draws the selection.
//!
//! - **Ours**: *Graphite dark* and *Graphite light* are the defaults; *High contrast dark* and
//!   *High contrast light* take their place while the window is in high contrast.
//! - **The others** keep their makers' colours, also where one is hard to read on its background:
//!   who chooses Solarized wants Solarized.

use crate::{Palette, Rgb, palette::rgb};

/// A colour scheme with its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Scheme {
    /// The name, the same in the list and in the settings file.
    pub name: &'static str,
    /// What the terminal draws with.
    pub palette: Palette,
    /// The background of selected text.
    pub selection: Rgb,
    /// The colour of selected text.
    pub selected_text: Rgb,
}

/// The scheme to use for a name ([`Scheme::find`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FoundScheme {
    /// The scheme of that name, or a Graphite one.
    pub scheme: &'static Scheme,
    /// Whether there is a scheme of that name. If not, Settings says "Not found: using Graphite."
    /// and the name stays as the user wrote it.
    pub is_known: bool,
}

impl Scheme {
    /// Ours, and the default in a dark window.
    pub const GRAPHITE_DARK: Scheme = Scheme {
        name: "Graphite dark",
        palette: Palette::DARK,
        selection: rgb(0x203f5f),
        selected_text: rgb(0xe6e9ef),
    };

    /// Ours, and the default in a light window.
    pub const GRAPHITE_LIGHT: Scheme = Scheme {
        name: "Graphite light",
        palette: Palette::LIGHT,
        selection: rgb(0xbfd2e6),
        selected_text: rgb(0x232831),
    };

    /// Ours, for a light window in high contrast.
    pub const HIGH_CONTRAST_LIGHT: Scheme = Scheme {
        name: "High contrast light",
        palette: Palette {
            foreground: rgb(0x000000),
            background: rgb(0xffffff),
            cursor: rgb(0x000000),
            ansi: [
                rgb(0x000000),
                rgb(0xa11620),
                rgb(0x0b5232),
                rgb(0x663f00),
                rgb(0x004a94),
                rgb(0x6f2a8a),
                rgb(0x07525f),
                rgb(0x4a5361),
                rgb(0x3a414c),
                rgb(0xa91c28),
                rgb(0x0c6340),
                rgb(0x754900),
                rgb(0x0055aa),
                rgb(0x7f3399),
                rgb(0x085f6e),
                rgb(0x4f5763),
            ],
        },
        selection: rgb(0x000000),
        selected_text: rgb(0xffffff),
    };

    /// Ours, for a dark window in high contrast.
    pub const HIGH_CONTRAST_DARK: Scheme = Scheme {
        name: "High contrast dark",
        palette: Palette {
            foreground: rgb(0xffffff),
            background: rgb(0x000000),
            cursor: rgb(0xffffff),
            ansi: [
                rgb(0x767676),
                rgb(0xff8080),
                rgb(0x36c888),
                rgb(0xfeca6e),
                rgb(0x62a9ef),
                rgb(0xc792ea),
                rgb(0x4fc1d6),
                rgb(0xd9d9d9),
                rgb(0xa6a6a6),
                rgb(0xffa8a8),
                rgb(0x7cf0b6),
                rgb(0xffe7a8),
                rgb(0xa8d2ff),
                rgb(0xe3c4fb),
                rgb(0x9be8f5),
                rgb(0xffffff),
            ],
        },
        selection: rgb(0xffffff),
        selected_text: rgb(0x000000),
    };

    /// Ethan Schoonover's Solarized (MIT), on its dark background.
    pub const SOLARIZED_DARK: Scheme = Scheme {
        name: "Solarized dark",
        palette: Palette {
            foreground: rgb(0x839496),
            background: rgb(0x002b36),
            cursor: rgb(0x839496),
            ansi: [
                rgb(0x073642),
                rgb(0xdc322f),
                rgb(0x859900),
                rgb(0xb58900),
                rgb(0x268bd2),
                rgb(0xd33682),
                rgb(0x2aa198),
                rgb(0xeee8d5),
                rgb(0x002b36),
                rgb(0xcb4b16),
                rgb(0x586e75),
                rgb(0x657b83),
                rgb(0x839496),
                rgb(0x6c71c4),
                rgb(0x93a1a1),
                rgb(0xfdf6e3),
            ],
        },
        selection: rgb(0x073642),
        selected_text: rgb(0x93a1a1),
    };

    /// Solarized on its light background, with the same sixteen colours.
    pub const SOLARIZED_LIGHT: Scheme = Scheme {
        name: "Solarized light",
        palette: Palette {
            foreground: rgb(0x657b83),
            background: rgb(0xfdf6e3),
            cursor: rgb(0x657b83),
            ansi: Self::SOLARIZED_DARK.palette.ansi,
        },
        selection: rgb(0xeee8d5),
        selected_text: rgb(0x586e75),
    };

    /// Pavel Pertsev's Gruvbox (MIT/X11), dark.
    pub const GRUVBOX_DARK: Scheme = Scheme {
        name: "Gruvbox dark",
        palette: Palette {
            foreground: rgb(0xebdbb2),
            background: rgb(0x282828),
            cursor: rgb(0xebdbb2),
            ansi: [
                rgb(0x282828),
                rgb(0xcc241d),
                rgb(0x98971a),
                rgb(0xd79921),
                rgb(0x458588),
                rgb(0xb16286),
                rgb(0x689d6a),
                rgb(0xa89984),
                rgb(0x928374),
                rgb(0xfb4934),
                rgb(0xb8bb26),
                rgb(0xfabd2f),
                rgb(0x83a598),
                rgb(0xd3869b),
                rgb(0x8ec07c),
                rgb(0xebdbb2),
            ],
        },
        selection: rgb(0x504945),
        selected_text: rgb(0xebdbb2),
    };

    /// Gruvbox, light.
    pub const GRUVBOX_LIGHT: Scheme = Scheme {
        name: "Gruvbox light",
        palette: Palette {
            foreground: rgb(0x3c3836),
            background: rgb(0xfbf1c7),
            cursor: rgb(0x3c3836),
            ansi: [
                rgb(0xfbf1c7),
                rgb(0xcc241d),
                rgb(0x98971a),
                rgb(0xd79921),
                rgb(0x458588),
                rgb(0xb16286),
                rgb(0x689d6a),
                rgb(0x7c6f64),
                rgb(0x928374),
                rgb(0x9d0006),
                rgb(0x79740e),
                rgb(0xb57614),
                rgb(0x076678),
                rgb(0x8f3f71),
                rgb(0x427b58),
                rgb(0x3c3836),
            ],
        },
        selection: rgb(0xebdbb2),
        selected_text: rgb(0x3c3836),
    };

    /// Sven Greb's Nord (MIT). It has no light form.
    pub const NORD: Scheme = Scheme {
        name: "Nord",
        palette: Palette {
            foreground: rgb(0xd8dee9),
            background: rgb(0x2e3440),
            cursor: rgb(0xd8dee9),
            ansi: [
                rgb(0x3b4252),
                rgb(0xbf616a),
                rgb(0xa3be8c),
                rgb(0xebcb8b),
                rgb(0x81a1c1),
                rgb(0xb48ead),
                rgb(0x88c0d0),
                rgb(0xe5e9f0),
                rgb(0x4c566a),
                rgb(0xbf616a),
                rgb(0xa3be8c),
                rgb(0xebcb8b),
                rgb(0x81a1c1),
                rgb(0xb48ead),
                rgb(0x8fbcbb),
                rgb(0xeceff4),
            ],
        },
        selection: rgb(0x434c5e),
        selected_text: rgb(0xd8dee9),
    };

    /// The Tango Desktop Project's palette, on GNOME Terminal's dark background.
    pub const TANGO_DARK: Scheme = Scheme {
        name: "Tango dark",
        palette: Palette {
            foreground: rgb(0xd3d7cf),
            background: rgb(0x2e3436),
            cursor: rgb(0xd3d7cf),
            ansi: [
                rgb(0x2e3436),
                rgb(0xcc0000),
                rgb(0x4e9a06),
                rgb(0xc4a000),
                rgb(0x3465a4),
                rgb(0x75507b),
                rgb(0x06989a),
                rgb(0xd3d7cf),
                rgb(0x555753),
                rgb(0xef2929),
                rgb(0x8ae234),
                rgb(0xfce94f),
                rgb(0x729fcf),
                rgb(0xad7fa8),
                rgb(0x34e2e2),
                rgb(0xeeeeec),
            ],
        },
        selection: rgb(0x555753),
        selected_text: rgb(0xeeeeec),
    };

    /// The same sixteen colours on GNOME Terminal's light background.
    pub const TANGO_LIGHT: Scheme = Scheme {
        name: "Tango light",
        palette: Palette {
            foreground: rgb(0x2e3436),
            background: rgb(0xeeeeec),
            cursor: rgb(0x2e3436),
            ansi: Self::TANGO_DARK.palette.ansi,
        },
        selection: rgb(0xd3d7cf),
        selected_text: rgb(0x2e3436),
    };

    /// Every scheme, in the order of the list.
    pub const ALL: &'static [Scheme] = &[
        Self::GRAPHITE_DARK,
        Self::GRAPHITE_LIGHT,
        Self::HIGH_CONTRAST_LIGHT,
        Self::HIGH_CONTRAST_DARK,
        Self::SOLARIZED_DARK,
        Self::SOLARIZED_LIGHT,
        Self::GRUVBOX_DARK,
        Self::GRUVBOX_LIGHT,
        Self::NORD,
        Self::TANGO_DARK,
        Self::TANGO_LIGHT,
    ];

    /// The default of a window: Graphite, or High contrast while the window is in high contrast.
    pub const fn default_for(is_dark: bool, is_high_contrast: bool) -> &'static Scheme {
        match (is_dark, is_high_contrast) {
            (true, false) => &Self::GRAPHITE_DARK,
            (false, false) => &Self::GRAPHITE_LIGHT,
            (true, true) => &Self::HIGH_CONTRAST_DARK,
            (false, true) => &Self::HIGH_CONTRAST_LIGHT,
        }
    }

    /// The scheme called `name`, letter for letter. For a name that is not known it is the Graphite
    /// one that suits the window, and the answer says so.
    pub fn find(name: &str, is_dark: bool) -> FoundScheme {
        match Self::ALL.iter().find(|scheme| scheme.name == name) {
            Some(scheme) => FoundScheme {
                scheme,
                is_known: true,
            },
            None => FoundScheme {
                scheme: Self::default_for(is_dark, false),
                is_known: false,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::palette::contrast_ratio;

    /// The least contrast of text (WCAG 2.2, AA), and of text in high contrast (AAA).
    const AA: f64 = 4.5;
    const AAA: f64 = 7.0;

    /// Every colour of text on its background, and its place among the sixteen.
    fn contrasts(scheme: &Scheme) -> Vec<(usize, f64)> {
        let palette = &scheme.palette;
        palette
            .ansi
            .iter()
            .map(|colour| contrast_ratio(*colour, palette.background))
            .enumerate()
            .collect()
    }

    fn assert_readable(scheme: &Scheme, least: f64, except: &[usize]) {
        let (name, palette) = (scheme.name, &scheme.palette);
        for (what, a, b) in [
            ("text", palette.foreground, palette.background),
            ("cursor", palette.cursor, palette.background),
            ("selected text", scheme.selected_text, scheme.selection),
        ] {
            let ratio = contrast_ratio(a, b);
            assert!(ratio >= least, "{name}, {what}: {ratio}");
        }
        for (colour, ratio) in contrasts(scheme) {
            // An exception that is none any more goes from the list.
            assert_eq!(
                ratio < least,
                except.contains(&colour),
                "{name}, colour {colour}: {ratio}"
            );
        }
    }

    #[test]
    fn graphite_is_readable_except_for_black_on_dark() {
        assert_readable(&Scheme::GRAPHITE_DARK, AA, &[0]);
        assert_readable(&Scheme::GRAPHITE_LIGHT, AA, &[]);
        // Black on the dark one is still to be seen.
        assert!((2.4..2.6).contains(&contrasts(&Scheme::GRAPHITE_DARK)[0].1));
    }

    #[test]
    fn high_contrast_is_aaa_except_for_black_on_dark() {
        assert_readable(&Scheme::HIGH_CONTRAST_DARK, AAA, &[0]);
        assert_readable(&Scheme::HIGH_CONTRAST_LIGHT, AAA, &[]);
        assert!(contrasts(&Scheme::HIGH_CONTRAST_DARK)[0].1 >= AA);
    }

    #[test]
    fn our_greys_keep_their_order() {
        for scheme in &Scheme::ALL[..4] {
            let ansi = scheme.palette.ansi;
            let light = |index: usize| contrast_ratio(ansi[index], rgb(0x000000));
            // Black, bright black, white, bright white.
            assert!(
                light(0) < light(8) && light(8) < light(7) && light(7) < light(15),
                "{}",
                scheme.name
            );
        }
    }

    #[test]
    fn every_name_is_found_as_it_is_written_and_there_are_eleven() {
        let names: HashSet<_> = Scheme::ALL.iter().map(|scheme| scheme.name).collect();
        assert_eq!((Scheme::ALL.len(), names.len()), (11, 11));
        for scheme in Scheme::ALL {
            for is_dark in [true, false] {
                let found = Scheme::find(scheme.name, is_dark);
                assert_eq!((found.scheme, found.is_known), (scheme, true));
            }
        }
    }

    #[test]
    fn an_unknown_name_gives_graphite_and_says_so() {
        for name in ["", "nord", "Nord ", "Graphite", "Solarized"] {
            for (is_dark, graphite) in [
                (true, Scheme::GRAPHITE_DARK),
                (false, Scheme::GRAPHITE_LIGHT),
            ] {
                let found = Scheme::find(name, is_dark);
                assert_eq!((*found.scheme, found.is_known), (graphite, false), "{name}");
            }
        }
    }

    #[test]
    fn a_window_in_high_contrast_has_defaults_of_its_own() {
        let name = |is_dark, is_high| Scheme::default_for(is_dark, is_high).name;
        assert_eq!(name(true, false), "Graphite dark");
        assert_eq!(name(false, false), "Graphite light");
        assert_eq!(name(true, true), "High contrast dark");
        assert_eq!(name(false, true), "High contrast light");
        assert_eq!(Scheme::default_for(true, false).palette, Palette::default());
    }

    /// The colours written in a cell of DESIGN's table, as `#rrggbb`.
    fn colours(cell: &str) -> Vec<Rgb> {
        cell.split('#')
            .skip(1)
            .map(|rest| rgb(u32::from_str_radix(&rest[..6], 16).unwrap()))
            .collect()
    }

    #[test]
    fn the_values_are_those_of_design() {
        let design = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/DESIGN.md");
        let design = std::fs::read_to_string(design).unwrap();
        let rows: Vec<Vec<&str>> = design
            .lines()
            .skip_while(|line| !line.starts_with("| Scheme | Background |"))
            .skip(2)
            .take_while(|line| line.starts_with('|'))
            .map(|line| line.trim_matches('|').split('|').map(str::trim).collect())
            .collect();
        assert_eq!(rows.len(), Scheme::ALL.len());
        for (row, scheme) in rows.iter().zip(Scheme::ALL) {
            assert_eq!(row[0], scheme.name);
            let palette = scheme.palette;
            assert_eq!(colours(row[1]), [palette.background], "{}", row[0]);
            assert_eq!(colours(row[2]), [palette.foreground], "{}", row[0]);
            assert_eq!(colours(row[3]), [palette.cursor], "{}", row[0]);
            assert_eq!(
                colours(row[4]),
                [scheme.selection, scheme.selected_text],
                "{}",
                row[0]
            );
            // "as Solarized dark"
            let ansi = match row[5].strip_prefix("as ") {
                Some(other) => rows.iter().find(|row| row[0] == other).unwrap(),
                None => row,
            };
            let all = [colours(ansi[5]), colours(ansi[6])].concat();
            assert_eq!(all, palette.ansi, "{}", row[0]);
        }
    }
}
