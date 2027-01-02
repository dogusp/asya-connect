//! `ImportItems`: the QML singleton with the list of what is in an export that was read, and what becomes of
//! each credential in it. Empty while none was read. The names are somebody else's text.

use std::pin::Pin;

use cxx_qt::{CxxQtType, Threading};
use cxx_qt_lib::{QString, QVariant};

use crate::bridge::rows::{list_model, to_row};
use crate::bridge::vault;
use crate::view::vault::credentials::{ImportRow, Importing, kind};

/// The QObject declaration (generated into C++ and Rust by cxx-qt).
#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++" {
        // Here as a plain C++ type: `tree.rs` has the functions that cxx-qt makes for a QObject of Qt's, and
        // a second bridge with them would not link.
        include!(<QtCore/QAbstractListModel>);
        /// Qt's list model.
        type QAbstractListModel;

        include!("cxx-qt-lib/qstring.h");
        /// Qt's string.
        type QString = cxx_qt_lib::QString;
        include!("cxx-qt-lib/qvariant.h");
        /// Qt's variant.
        type QVariant = cxx_qt_lib::QVariant;
        include!("cxx-qt-lib/qmodelindex.h");
        /// Qt's model index.
        type QModelIndex = cxx_qt_lib::QModelIndex;
        include!("cxx-qt-lib/qhash.h");
        /// The role names.
        type QHash_i32_QByteArray = cxx_qt_lib::QHash<cxx_qt_lib::QHashPair_i32_QByteArray>;
        include!("cxx-qt-lib/qlist.h");
        /// A list of roles.
        type QList_i32 = cxx_qt_lib::QList<i32>;
    }

    #[auto_cxx_name]
    extern "RustQt" {
        /// What is in the export that was read, for the QML side. Roles: `name`, `kind`, `kindText` and `user` as
        /// in `Credentials`; `taken`, whether the vault has one of this name ("no", "same", or "other" when that
        /// is not the same), with `differs` in words; `take`, what becomes of it ("leave", "add", "replace");
        /// `newName`, the name it is or would be added under; and `problem`, why it can't be taken over at all,
        /// which is empty when it can. Show the names as plain text.
        #[qobject]
        #[base = QAbstractListModel]
        #[qml_element]
        #[qml_singleton]
        type ImportItems = super::ImportItemsRust;

        /// What becomes of the credential in `row`: "leave", "add" under `new_name` (a free name when that is
        /// empty), or "replace" the vault's own. False, and nothing changes, when that cannot be: only one
        /// with `taken` "other" replaces, and one with a `problem` stays out.
        #[qinvokable]
        fn answer(self: &ImportItems, row: i32, take: &QString, new_name: &QString) -> bool;
    }

    unsafe extern "RustQt" {
        /// Qt's: rows `first` to `last` are about to be inserted.
        #[inherit]
        #[cxx_name = "beginInsertRows"]
        fn begin_insert_rows(
            self: Pin<&mut ImportItems>,
            parent: &QModelIndex,
            first: i32,
            last: i32,
        );
        /// Qt's: the rows are inserted.
        #[inherit]
        #[cxx_name = "endInsertRows"]
        fn end_insert_rows(self: Pin<&mut ImportItems>);
        /// Qt's: rows `first` to `last` are about to be removed.
        #[inherit]
        #[cxx_name = "beginRemoveRows"]
        fn begin_remove_rows(
            self: Pin<&mut ImportItems>,
            parent: &QModelIndex,
            first: i32,
            last: i32,
        );
        /// Qt's: the rows are removed.
        #[inherit]
        #[cxx_name = "endRemoveRows"]
        fn end_remove_rows(self: Pin<&mut ImportItems>);
        /// Qt's index of a row and column.
        #[inherit]
        #[cxx_name = "index"]
        fn model_index(
            self: &ImportItems,
            row: i32,
            column: i32,
            parent: &QModelIndex,
        ) -> QModelIndex;

        /// Qt's signal that rows show something else.
        #[inherit]
        #[qsignal]
        #[cxx_name = "dataChanged"]
        fn data_changed(
            self: Pin<&mut ImportItems>,
            top_left: &QModelIndex,
            bottom_right: &QModelIndex,
            roles: &QList_i32,
        );
    }

    extern "RustQt" {
        #[cxx_override]
        #[cxx_name = "data"]
        fn data(self: &ImportItems, index: &QModelIndex, role: i32) -> QVariant;

        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &ImportItems, parent: &QModelIndex) -> i32;

        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &ImportItems) -> QHash_i32_QByteArray;
    }

    impl cxx_qt::Initialize for ImportItems {}
    impl cxx_qt::Threading for ImportItems {}
}

impl cxx_qt::Initialize for qobject::ImportItems {
    fn initialize(self: Pin<&mut Self>) {
        vault::show_imports_in(self.qt_thread());
    }
}

/// The Rust side of `ImportItems`.
#[derive(Default)]
pub struct ImportItemsRust {
    /// The rows as Qt has been told about them.
    rows: Vec<ImportRow>,
}

/// The roles of a row (`Qt::UserRole` is 256), with the names QML reads them by.
const ROLES: &[(i32, &str)] = &[
    (ROLE_NAME, "name"),
    (ROLE_KIND, "kind"),
    (ROLE_KIND_TEXT, "kindText"),
    (ROLE_USER, "user"),
    (ROLE_TAKEN, "taken"),
    (ROLE_DIFFERS, "differs"),
    (ROLE_TAKE, "take"),
    (ROLE_NEW_NAME, "newName"),
    (ROLE_PROBLEM, "problem"),
];
const ROLE_NAME: i32 = 256;
const ROLE_KIND: i32 = 257;
const ROLE_KIND_TEXT: i32 = 258;
const ROLE_USER: i32 = 259;
const ROLE_TAKEN: i32 = 260;
const ROLE_DIFFERS: i32 = 261;
const ROLE_TAKE: i32 = 262;
const ROLE_NEW_NAME: i32 = 263;
const ROLE_PROBLEM: i32 = 264;

fn value(row: &ImportRow, role: i32) -> QVariant {
    let text = match role {
        ROLE_NAME => row.name.as_str(),
        ROLE_KIND => kind(row.kind).0,
        ROLE_KIND_TEXT => kind(row.kind).1,
        ROLE_USER => row.user.as_str(),
        ROLE_TAKEN => row.taken,
        ROLE_DIFFERS => row.differs.as_str(),
        ROLE_TAKE => row.take,
        ROLE_NEW_NAME => row.new_name.as_str(),
        ROLE_PROBLEM => row.problem.as_str(),
        _ => return QVariant::default(),
    };
    QVariant::from(&QString::from(text))
}

list_model!(
    qobject::ImportItems,
    ImportRow,
    ROLES,
    value,
    |row: &ImportRow| row.number
);

impl qobject::ImportItems {
    /// This is what was read, from now on; `None` when there is nothing.
    pub fn show(self: Pin<&mut Self>, import: Option<&Importing>) {
        let rows = import.map(Importing::rows).unwrap_or_default();
        self.show_rows(&rows);
    }

    fn answer(&self, row: i32, take: &QString, new_name: &QString) -> bool {
        let (Some(row), Some(keeper)) = (to_row(row), vault::keeper()) else {
            return false;
        };
        keeper.answer_import(row, &String::from(take), &String::from(new_name))
    }
}
