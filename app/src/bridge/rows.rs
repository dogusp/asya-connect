//! What the list models have in common: numbers of rows on their way to Qt and back, and [`list_model!`] for
//! a model that only shows rows somebody else decides on. `Tree` has more to do and does it itself.

/// Row numbers are small; one past `i32::MAX` cannot happen in a list Qt can show.
pub(super) fn to_i32(value: usize) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

pub(super) fn to_row(value: i32) -> Option<usize> {
    usize::try_from(value).ok()
}

/// The part of a `QAbstractListModel` that is the same for each: `$model` is the QObject, whose Rust side has
/// `rows: Vec<$row>`; `$roles` are its roles with their names, `$value` what a row has in one, and `$key` what
/// makes a row the same one when it changes. The QObject declares what it overrides and inherits, as the
/// bridge has to.
macro_rules! list_model {
    ($model:ty, $row:ty, $roles:expr, $value:expr, $key:expr) => {
        impl $model {
            /// Brings Qt's rows to `rows` through begin/end pairs, so that the list keeps its place.
            fn show_rows(mut self: ::std::pin::Pin<&mut Self>, rows: &[$row]) {
                use $crate::bridge::rows::to_i32;
                use $crate::view::rowdiff::{ModelOp, diff};

                let ops = diff(&self.rust().rows, rows, $key, |one: &$row, other: &$row| {
                    one == other
                });
                let root = ::cxx_qt_lib::QModelIndex::default();
                for op in ops {
                    match op {
                        ModelOp::Remove { first, last } => {
                            self.as_mut()
                                .begin_remove_rows(&root, to_i32(first), to_i32(last));
                            self.as_mut().rust_mut().get_mut().rows.drain(first..=last);
                            self.as_mut().end_remove_rows();
                        }
                        ModelOp::Insert { first, last } => {
                            self.as_mut()
                                .begin_insert_rows(&root, to_i32(first), to_i32(last));
                            let fresh = rows[first..=last].to_vec();
                            self.as_mut()
                                .rust_mut()
                                .get_mut()
                                .rows
                                .splice(first..first, fresh);
                            self.as_mut().end_insert_rows();
                        }
                        ModelOp::Update { first, last } => {
                            self.as_mut().rust_mut().get_mut().rows[first..=last]
                                .clone_from_slice(&rows[first..=last]);
                            let top = self.model_index(to_i32(first), 0, &root);
                            let bottom = self.model_index(to_i32(last), 0, &root);
                            self.as_mut().data_changed(
                                &top,
                                &bottom,
                                &::cxx_qt_lib::QList::default(),
                            );
                        }
                    }
                }
                debug_assert!(self.rust().rows == rows);
            }

            fn data(&self, index: &::cxx_qt_lib::QModelIndex, role: i32) -> ::cxx_qt_lib::QVariant {
                $crate::bridge::rows::to_row(index.row())
                    .and_then(|row| self.rust().rows.get(row))
                    .map_or_else(::cxx_qt_lib::QVariant::default, |row| $value(row, role))
            }

            fn row_count(&self, parent: &::cxx_qt_lib::QModelIndex) -> i32 {
                if parent.is_valid() {
                    return 0;
                }
                $crate::bridge::rows::to_i32(self.rust().rows.len())
            }

            fn role_names(&self) -> ::cxx_qt_lib::QHash<::cxx_qt_lib::QHashPair_i32_QByteArray> {
                let mut roles =
                    ::cxx_qt_lib::QHash::<::cxx_qt_lib::QHashPair_i32_QByteArray>::default();
                for (role, name) in $roles {
                    roles.insert(*role, ::cxx_qt_lib::QByteArray::from(*name));
                }
                roles
            }
        }
    };
}
pub(super) use list_model;
