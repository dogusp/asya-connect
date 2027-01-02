//! `Credentials`: the QML singleton with the list of the vault's credentials, by name. Empty while the vault is
//! not open. What is done with one is asked of `Vault`, by its name. Secrets are never here.

use std::pin::Pin;
use std::sync::Arc;

use asya_connect_core::CredentialInfo;
use cxx_qt::{CxxQtType, Threading};
use cxx_qt_lib::{QString, QVariant};

use crate::bridge::rows::{list_model, to_i32};
use crate::bridge::vault;
use crate::view::vault::credentials::{CredentialRow, kind};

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
        /// The credentials in the vault, for the QML side. Roles: `credentialId` for an export, `name`, `kind`
        /// ("password", "sshKey", "keyPassphrase", "token"), `kindText` and `user`.
        #[qobject]
        #[base = QAbstractListModel]
        #[qml_element]
        #[qml_singleton]
        #[qproperty(i32, total, READ, NOTIFY)]
        type Credentials = super::CredentialsRust;

        /// Leaves only the rows that the search for `text` finds; all of them when it is empty. `total` counts
        /// those that are left out too.
        #[qinvokable]
        fn set_filter(self: Pin<&mut Credentials>, text: &QString);
    }

    unsafe extern "RustQt" {
        /// Qt's: rows `first` to `last` are about to be inserted.
        #[inherit]
        #[cxx_name = "beginInsertRows"]
        fn begin_insert_rows(
            self: Pin<&mut Credentials>,
            parent: &QModelIndex,
            first: i32,
            last: i32,
        );
        /// Qt's: the rows are inserted.
        #[inherit]
        #[cxx_name = "endInsertRows"]
        fn end_insert_rows(self: Pin<&mut Credentials>);
        /// Qt's: rows `first` to `last` are about to be removed.
        #[inherit]
        #[cxx_name = "beginRemoveRows"]
        fn begin_remove_rows(
            self: Pin<&mut Credentials>,
            parent: &QModelIndex,
            first: i32,
            last: i32,
        );
        /// Qt's: the rows are removed.
        #[inherit]
        #[cxx_name = "endRemoveRows"]
        fn end_remove_rows(self: Pin<&mut Credentials>);
        /// Qt's index of a row and column.
        #[inherit]
        #[cxx_name = "index"]
        fn model_index(
            self: &Credentials,
            row: i32,
            column: i32,
            parent: &QModelIndex,
        ) -> QModelIndex;

        /// Qt's signal that rows show something else.
        #[inherit]
        #[qsignal]
        #[cxx_name = "dataChanged"]
        fn data_changed(
            self: Pin<&mut Credentials>,
            top_left: &QModelIndex,
            bottom_right: &QModelIndex,
            roles: &QList_i32,
        );
    }

    extern "RustQt" {
        #[cxx_override]
        #[cxx_name = "data"]
        fn data(self: &Credentials, index: &QModelIndex, role: i32) -> QVariant;

        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &Credentials, parent: &QModelIndex) -> i32;

        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &Credentials) -> QHash_i32_QByteArray;
    }

    impl cxx_qt::Initialize for Credentials {}
    impl cxx_qt::Threading for Credentials {}
}

impl cxx_qt::Initialize for qobject::Credentials {
    fn initialize(self: Pin<&mut Self>) {
        vault::show_credentials_in(self.qt_thread());
    }
}

/// The Rust side of `Credentials`.
#[derive(Default)]
pub struct CredentialsRust {
    /// The rows as Qt has been told about them.
    rows: Vec<CredentialRow>,
    /// What they were made of.
    list: Arc<Vec<CredentialInfo>>,
    /// How many there are.
    total: i32,
    /// What the user searches.
    filter: String,
}

/// The roles of a row (`Qt::UserRole` is 256), with the names QML reads them by.
const ROLES: &[(i32, &str)] = &[
    (ROLE_ID, "credentialId"),
    (ROLE_NAME, "name"),
    (ROLE_KIND, "kind"),
    (ROLE_KIND_TEXT, "kindText"),
    (ROLE_USER, "user"),
];
const ROLE_ID: i32 = 256;
const ROLE_NAME: i32 = 257;
const ROLE_KIND: i32 = 258;
const ROLE_KIND_TEXT: i32 = 259;
const ROLE_USER: i32 = 260;

fn value(row: &CredentialRow, role: i32) -> QVariant {
    let text = match role {
        ROLE_ID => row.id.as_str(),
        ROLE_NAME => row.name.as_str(),
        ROLE_KIND => kind(row.kind).0,
        ROLE_KIND_TEXT => kind(row.kind).1,
        ROLE_USER => row.user.as_str(),
        _ => return QVariant::default(),
    };
    QVariant::from(&QString::from(text))
}

list_model!(
    qobject::Credentials,
    CredentialRow,
    ROLES,
    value,
    |row: &CredentialRow| row.id.clone()
);

impl qobject::Credentials {
    /// These are the credentials from now on.
    pub fn show(mut self: Pin<&mut Self>, list: Arc<Vec<CredentialInfo>>) {
        if Arc::ptr_eq(&self.rust().list, &list) {
            return;
        }
        let total = to_i32(list.len());
        self.as_mut().rust_mut().get_mut().list = list;
        self.as_mut().show_found();
        if self.rust().total != total {
            self.as_mut().rust_mut().get_mut().total = total;
            self.total_changed();
        }
    }

    fn set_filter(mut self: Pin<&mut Self>, text: &QString) {
        self.as_mut().rust_mut().get_mut().filter = String::from(text);
        self.show_found();
    }

    fn show_found(self: Pin<&mut Self>) {
        let all = self.rust();
        let rows: Vec<_> = all
            .list
            .iter()
            .map(CredentialRow::of)
            .filter(|row| row.is_found_by(&all.filter))
            .collect();
        self.show_rows(&rows);
    }
}
