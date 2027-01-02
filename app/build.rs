//! Builds the QML module `AsyaConnect` (the QML files, the Rust QObjects, the C++ glue and the
//! bundled fonts, all compiled into the executable) and, for the QML tests only, the Qt Quick Test
//! entry. What a system needs of its own is in [`System`]; the rest is the same on all of them.

use std::path::{Path, PathBuf};
use std::process::Command;

use cxx_qt_build::{CxxQtBuilder, QResource, QResources, QmlFile, QmlModule};

/// Every QML file of the module; files under `qml/Controls/` are our own controls.
const QML_FILES: &[&str] = &[
    "qml/Main.qml",
    "qml/MainView.qml",
    "qml/TitleBar.qml",
    "qml/ConnectionPane.qml",
    "qml/TreeRow.qml",
    "qml/MessageBar.qml",
    "qml/EmptyState.qml",
    "qml/StatusBar.qml",
    "qml/ResizeEdges.qml",
    "qml/TypeStyle.qml",
    "qml/Controls/Label.qml",
    "qml/Controls/Icon.qml",
    "qml/Controls/IconButton.qml",
    "qml/Controls/FocusRing.qml",
    "qml/Controls/Separator.qml",
    "qml/Controls/SplitHandle.qml",
    "qml/Controls/ToolTip.qml",
    "qml/Controls/TextField.qml",
    "qml/Controls/Menu.qml",
    "qml/Controls/MenuItem.qml",
    "qml/Controls/MenuSeparator.qml",
    "qml/Controls/Badge.qml",
    "qml/Controls/StatusMark.qml",
    "qml/Controls/TextButton.qml",
    "qml/Controls/KeyCap.qml",
    "qml/Controls/ScrollBar.qml",
    "qml/Controls/Button.qml",
    "qml/Controls/Card.qml",
    "qml/Controls/CheckBox.qml",
    "qml/Controls/Choice.qml",
    "qml/Controls/CommandCard.qml",
    "qml/Controls/Dialog.qml",
    "qml/Controls/FormField.qml",
    "qml/Controls/Note.qml",
    "qml/Controls/Pressable.qml",
    "qml/Controls/SecretField.qml",
    "qml/Controls/Segmented.qml",
    "qml/Controls/Spinner.qml",
    "qml/Controls/StateLine.qml",
    "qml/Controls/StrengthBar.qml",
    "qml/Controls/Switch.qml",
    "qml/Controls/TextArea.qml",
    "qml/Dialogs.qml",
    "qml/Settings/CredentialsPage.qml",
    "qml/Settings/IsolationCard.qml",
    "qml/Settings/SecurityPage.qml",
    "qml/Settings/SettingsPage.qml",
    "qml/Settings/SettingsRow.qml",
    "qml/Settings/SettingsWindow.qml",
    "qml/Vault/AddKey.qml",
    "qml/Vault/AllowWeaker.qml",
    "qml/Vault/ChangePassword.qml",
    "qml/Vault/CreateVault.qml",
    "qml/Vault/DeleteCopies.qml",
    "qml/Vault/EditCredential.qml",
    "qml/Vault/ExportCredentials.qml",
    "qml/Vault/ImportFile.qml",
    "qml/Vault/ImportList.qml",
    "qml/Vault/KeySteps.qml",
    "qml/Vault/NameQuestion.qml",
    "qml/Vault/NewPassword.qml",
    "qml/Vault/OlderCopies.qml",
    "qml/Vault/PasswordQuestion.qml",
    "qml/Vault/RenameCredential.qml",
    "qml/Vault/RenameKey.qml",
    "qml/Vault/ResetPassword.qml",
    "qml/Vault/StillOpen.qml",
    "qml/Vault/UnlockVault.qml",
    "qml/Vault/VaultChanged.qml",
    "qml/Vault/VaultDialog.qml",
    "qml/Vault/VaultNotSaved.qml",
    "qml/Vault/VaultTrouble.qml",
];

/// QML singletons.
const QML_SINGLETONS: &[&str] = &["qml/Theme.qml", "qml/Controls/Icons.qml"];

/// The bundled fonts (`resources/fonts/README.md`), under `:/asya-connect/resources/fonts/` in the
/// resources.
const FONTS: &[&str] = &[
    "UbuntuSans-Regular.ttf",
    "UbuntuSans-Medium.ttf",
    "UbuntuSans-SemiBold.ttf",
    "UbuntuSansMono-Regular.ttf",
    "UbuntuSansMono-Medium.ttf",
];

/// What is built for one system only.
struct System {
    /// Beside the C++ that is built everywhere.
    cpp_files: &'static [&'static str],
    qt_modules: &'static [&'static str],
    /// What uses Qt's private API, and whose private headers it sees.
    private_cpp: &'static [&'static str],
    private_modules: &'static [&'static str],
}

/// The tree's levels for screen readers ([`build_private_api`]).
const PRIVATE_CPP: &str = "cpp/qtprivate.cpp";

const LINUX: System = System {
    cpp_files: &["cpp/platform_linux.cpp"],
    qt_modules: &["WaylandClient"],
    // The activation token and the window's name for the portals.
    private_cpp: &[PRIVATE_CPP, "cpp/qtprivate_wayland.cpp"],
    private_modules: &[
        "QtCore",
        "QtGui",
        "QtQml",
        "QtQuick",
        "QtWaylandGlobal",
        "QtWaylandClient",
    ],
};

const WINDOWS: System = System {
    cpp_files: &["cpp/platform_windows.cpp", "cpp/systemlook.cpp"],
    qt_modules: &[],
    private_cpp: &[PRIVATE_CPP],
    private_modules: &["QtCore", "QtGui", "QtQml", "QtQuick"],
};

const MACOS: System = System {
    cpp_files: &["cpp/platform_macos.cpp", "cpp/systemlook.cpp"],
    ..WINDOWS
};

/// The system the program is built for, which need not be the one it is built on.
fn system() -> System {
    match std::env::var("CARGO_CFG_TARGET_OS").as_deref() {
        Ok("linux") => LINUX,
        Ok("windows") => WINDOWS,
        Ok("macos") => MACOS,
        other => fail(&format!(
            "Asya Connect is for Linux, Windows and macOS, not for {}",
            other.unwrap_or("an unnamed system")
        )),
    }
}

/// Where this Qt's headers are. On macOS each module is a framework with its own.
struct Headers {
    folder: PathBuf,
    /// Where the frameworks are, if Qt is made of them.
    frameworks: Option<PathBuf>,
    version: String,
}

impl Headers {
    fn find() -> Self {
        let libs = PathBuf::from(qmake_query("QT_INSTALL_LIBS"));
        Self {
            folder: PathBuf::from(qmake_query("QT_INSTALL_HEADERS")),
            frameworks: libs.join("QtCore.framework").is_dir().then_some(libs),
            version: qmake_query("QT_VERSION"),
        }
    }

    /// The folder with `module`'s own headers.
    fn of(&self, module: &str) -> PathBuf {
        match &self.frameworks {
            Some(libs) => libs.join(format!("{module}.framework")).join("Headers"),
            None => self.folder.join(module),
        }
    }

    /// Gives `build` the headers of `module`: as `<QtGui/QWindow>` and as `<QWindow>`.
    fn give(&self, build: &mut cc::Build, module: &str) {
        build.include(self.of(module));
    }

    /// Gives `build` what every module needs.
    fn give_common(&self, build: &mut cc::Build) {
        build.cpp(true).std("c++17").include(&self.folder);
        if let Some(libs) = &self.frameworks {
            build.flag(format!("-F{}", libs.display()));
        }
        if build.get_compiler().is_like_msvc() {
            // Qt's headers refuse a compiler that hides which C++ it speaks.
            build.flag("/Zc:__cplusplus").flag("/permissive-");
        }
    }
}

/// The Qt minor version whose private API `cpp/qtprivate*.cpp` were written and checked against.
const QT_PRIVATE_API_MINOR: &str = "6.12";

fn main() {
    let system = system();
    let headers = Headers::find();
    let version = &headers.version;
    if !version.starts_with(&format!("{QT_PRIVATE_API_MINOR}.")) {
        fail(&format!(
            "Asya Connect is built against Qt {QT_PRIVATE_API_MINOR}, this is Qt {version}: \
             cpp/qtprivate*.cpp use Qt's private API, check them for this version first"
        ));
    }
    // For the tests that check the pin (tests/private_api.rs).
    println!("cargo::rustc-env=ASYA_CONNECT_QT_VERSION={version}");

    let module = QmlModule::new("AsyaConnect")
        .qml_files(QML_FILES.iter().copied())
        .qml_files(
            QML_SINGLETONS
                .iter()
                .map(|file| QmlFile::from(*file).singleton(true)),
        );

    let fonts = QResource::new()
        .prefix("/asya-connect")
        .files(FONTS.iter().map(|font| format!("resources/fonts/{font}")));

    let mut builder = CxxQtBuilder::new_qml_module(module)
        .qt_module("Gui")
        .qt_module("Qml")
        .qt_module("Quick")
        .files([
            "src/bridge/credentials.rs",
            "src/bridge/field.rs",
            "src/bridge/imports.rs",
            "src/bridge/security.rs",
            "src/bridge/shell.rs",
            "src/bridge/tree.rs",
            "src/bridge/vault.rs",
            "src/bridge/qtglue.rs",
        ])
        .cpp_file("cpp/qtglue.h")
        .cpp_file("cpp/qtglue.cpp")
        // The tree row's root item, a QML type of the module (QML_ELEMENT).
        .cpp_file("cpp/treerow.h")
        .cpp_file("cpp/treerow.cpp")
        .qrc_resources(QResources::new().resource(fonts));
    for module in system.qt_modules {
        builder = builder.qt_module(module);
    }
    for file in system.cpp_files {
        builder = builder.cpp_file(file);
    }
    for header in ["cpp/platform.h", "cpp/systemlook.h", "cpp/field.h"] {
        println!("cargo::rerun-if-changed={header}");
    }
    // SAFETY: cxx-qt marks this unsafe because the cc::Build is its own state; only an include
    // directory is added. Qt's type registrar includes `treerow.h` by its bare name in the code it
    // generates for the QML module.
    let builder = unsafe {
        builder.cc_builder(|cc| {
            cc.include("cpp");
        })
    };
    builder.build();

    build_private_api(&system, &headers);

    // The X11 startup notification (cpp/platform_linux.cpp) is sent on Qt's own XCB connection, when
    // this Qt has X11 support at all. No other system's Qt has it.
    if qt_gui_has_feature(&headers, "xcb") {
        println!("cargo::rustc-link-lib=xcb");
    }

    build_quick_test_entry(&headers);
}

/// Compiles the files that use Qt's private API on their own: only they see Qt's private headers
/// (QtQuick's for `QAccessibleQuickItem`, on Linux QtWaylandClient's, and those they include from other
/// modules). Linked into the library like the other C++ files.
fn build_private_api(system: &System, headers: &Headers) {
    for file in [
        "cpp/qtprivate.h",
        "cpp/qtprivate_wayland.h",
        "cpp/treerow.h",
    ]
    .iter()
    .chain(system.private_cpp)
    {
        println!("cargo::rerun-if-changed={file}");
    }
    let mut build = cc::Build::new();
    headers.give_common(&mut build);
    build.files(system.private_cpp);
    for module in system.private_modules {
        let private = headers.of(module).join(&headers.version);
        if !private.join(module).join("private").is_dir() {
            fail(&format!(
                "Qt's private headers for {module} are missing ({}); install Qt's private \
                 development files (Fedora: qt6-qtbase-private-devel for QtCore's, QtGui's \
                 and QtWaylandClient's, qt6-qtdeclarative-devel for QtQml's and QtQuick's; Qt's own \
                 installer has them with Qt itself)",
                private.display()
            ));
        }
        headers.give(&mut build, module);
        build.include(private.join(module)).include(private);
    }
    build.compile("asya_connect_qtprivate");
}

/// Whether Qt Gui was built with `feature` (its `qtgui-config.h`).
fn qt_gui_has_feature(headers: &Headers, feature: &str) -> bool {
    let config = headers.of("QtGui").join("qtgui-config.h");
    println!("cargo::rerun-if-changed={}", config.display());
    std::fs::read_to_string(&config).is_ok_and(|text| {
        text.lines()
            .any(|line| line.trim() == format!("#define QT_FEATURE_{feature} 1"))
    })
}

/// The Qt Quick Test entry (`cpp/quicktest.cpp`) is linked into the test executables only, so
/// the program itself never loads Qt's test libraries.
fn build_quick_test_entry(headers: &Headers) {
    println!("cargo::rerun-if-changed=cpp/quicktest.cpp");
    println!("cargo::rerun-if-env-changed=QMAKE");
    let libs = qmake_query("QT_INSTALL_LIBS");
    let Ok(out) = std::env::var("OUT_DIR") else {
        fail("Cargo did not set OUT_DIR");
    };

    // The test entry has QObjects of its own (the setup and the hooks the tests call). Where `moc` is
    // differs: Windows' Qt has its programs beside each other.
    let moc = ["QT_INSTALL_LIBEXECS", "QT_INSTALL_BINS"]
        .into_iter()
        .map(|place| {
            PathBuf::from(qmake_query(place)).join(format!("moc{}", std::env::consts::EXE_SUFFIX))
        })
        .find(|moc| moc.is_file())
        .unwrap_or_else(|| fail("Qt's moc is not where qmake says Qt's programs are"));
    let moc_output = Path::new(&out).join("quicktest.moc");
    match Command::new(&moc)
        .arg("cpp/quicktest.cpp")
        .arg("-o")
        .arg(&moc_output)
        .status()
    {
        Ok(status) if status.success() => {}
        Ok(status) => fail(&format!(
            "{} failed on cpp/quicktest.cpp: {status}",
            moc.display()
        )),
        Err(error) => fail(&format!("cannot run {}: {error}", moc.display())),
    }

    let mut build = cc::Build::new();
    headers.give_common(&mut build);
    build
        .file("cpp/quicktest.cpp")
        .include(&out)
        .cargo_metadata(false);
    for module in ["QtCore", "QtGui", "QtQml", "QtQuickTest"] {
        headers.give(&mut build, module);
    }
    let msvc = build.get_compiler().is_like_msvc();
    build.compile("asya_connect_quicktest");
    let arguments = if msvc {
        vec![
            format!("{out}\\asya_connect_quicktest.lib"),
            format!("/LIBPATH:{libs}"),
            "Qt6QuickTest.lib".to_owned(),
        ]
    } else if headers.frameworks.is_some() {
        vec![
            format!("{out}/libasya_connect_quicktest.a"),
            format!("-F{libs}"),
            "-framework".to_owned(),
            "QtQuickTest".to_owned(),
        ]
    } else {
        vec![
            format!("{out}/libasya_connect_quicktest.a"),
            format!("-L{libs}"),
            "-lQt6QuickTest".to_owned(),
        ]
    };
    for argument in arguments {
        println!("cargo::rustc-link-arg-tests={argument}");
    }
}

/// Asks Qt's qmake where Qt is, as cxx-qt-build does (`QMAKE` names it when several are
/// installed).
fn qmake_query(variable: &str) -> String {
    let qmake = std::env::var("QMAKE").unwrap_or_else(|_| "qmake6".to_owned());
    match Command::new(&qmake).args(["-query", variable]).output() {
        Ok(output) if output.status.success() => {
            String::from_utf8_lossy(&output.stdout).trim().to_owned()
        }
        Ok(output) => fail(&format!(
            "`{qmake} -query {variable}` failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )),
        Err(error) => fail(&format!("cannot run `{qmake}`: {error}")),
    }
}

/// Stops the build with a message Cargo shows.
fn fail(message: &str) -> ! {
    println!("cargo::error={message}");
    std::process::exit(1)
}
