//! The calls into the Windows shell. All of this program's `unsafe` is here.

use asya_connect_platform::desktop::DesktopFailure;
use asya_connect_platform::dialogs::{DialogAnswer, DialogRequest, words};
use asya_connect_platform::values::{
    ChooserKind, ChosenFiles, FileChooserRequest, MAX_CHOSEN_FILES, OpenLinkRequest, ParentWindow,
    PortalPath,
};
use windows::Win32::Foundation::{E_INVALIDARG, ERROR_CANCELLED, HWND};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoCreateInstance,
    CoInitializeEx, CoTaskMemFree,
};
use windows::Win32::UI::Shell::Common::COMDLG_FILTERSPEC;
use windows::Win32::UI::Shell::{
    FILEOPENDIALOGOPTIONS, FOS_ALLOWMULTISELECT, FOS_DONTADDTORECENT, FOS_FILEMUSTEXIST,
    FOS_FORCEFILESYSTEM, FOS_NOCHANGEDIR, FOS_OVERWRITEPROMPT, FOS_PATHMUSTEXIST, FOS_PICKFOLDERS,
    FileOpenDialog, FileSaveDialog, IFileDialog, IFileOpenDialog, IShellItem, SEE_MASK_FLAG_NO_UI,
    SEE_MASK_NOASYNC, SHCreateItemFromParsingName, SHELLEXECUTEINFOW, SIGDN_FILESYSPATH,
    ShellExecuteExW,
};
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::{Error, HSTRING, Interface as _, PCWSTR, Result, w};

/// Does what was asked. Called once, on the main thread.
pub(crate) fn show(request: &DialogRequest) -> DialogAnswer {
    // SAFETY: nothing reserved; the program's only thread, before its first COM call. It is never
    // undone: the program ends right after.
    let started =
        unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
    if let Err(error) = started.ok() {
        return failed(&error);
    }
    match request {
        DialogRequest::Choose(request) => choose(request),
        DialogRequest::OpenLink(request) => match open(request) {
            Ok(()) => DialogAnswer::Done,
            Err(error) => failed(&error),
        },
    }
}

fn is_cancelled(error: &Error) -> bool {
    error.code() == ERROR_CANCELLED.to_hresult()
}

fn failed(error: &Error) -> DialogAnswer {
    let failure = if is_cancelled(error) {
        DesktopFailure::Cancelled
    } else {
        DesktopFailure::Failed
    };
    DialogAnswer::Failed(failure, error.code().0)
}

/// The window the dialog belongs to, as Windows wants it.
fn owner(parent: Option<&ParentWindow>) -> Option<HWND> {
    let handle = parent?.windows_handle()?;
    // Handles of windows have 32 bits that mean something, with a sign.
    Some(HWND(handle.get().cast_signed() as isize as *mut _))
}

// --- The file dialog -----------------------------------------------------------------------------

fn choose(request: &FileChooserRequest) -> DialogAnswer {
    let names = match ask(request) {
        Ok(names) => names,
        Err(error) if is_cancelled(&error) => return DialogAnswer::Dismissed,
        Err(error) => return failed(&error),
    };
    answer(request.kind(), names)
}

/// What the dialog gave, checked. A name that is `None` has no path, or is not text.
fn answer(kind: ChooserKind, names: Vec<Option<String>>) -> DialogAnswer {
    if names.len() > MAX_CHOSEN_FILES {
        return DialogAnswer::Failed(DesktopFailure::TooManyFiles, 0);
    }
    let paths: Option<Vec<PortalPath>> = names
        .into_iter()
        .map(|name| PortalPath::new(name?).ok())
        .collect();
    let Some(paths) = paths else {
        return DialogAnswer::Failed(DesktopFailure::NotLocal, 0);
    };
    match ChosenFiles::new(kind, paths) {
        Ok(files) => DialogAnswer::Files(files),
        Err(_) => DialogAnswer::Failed(DesktopFailure::InvalidAnswer, 0),
    }
}

fn options(kind: ChooserKind) -> FILEOPENDIALOGOPTIONS {
    // Only what has a path; and nothing goes into the list of documents used last.
    let all = FOS_FORCEFILESYSTEM | FOS_NOCHANGEDIR | FOS_PATHMUSTEXIST | FOS_DONTADDTORECENT;
    all | match kind {
        ChooserKind::OpenFile => FOS_FILEMUSTEXIST,
        ChooserKind::OpenFiles => FOS_FILEMUSTEXIST | FOS_ALLOWMULTISELECT,
        ChooserKind::OpenFolder => FOS_PICKFOLDERS,
        ChooserKind::SaveFile => FOS_OVERWRITEPROMPT,
    }
}

/// Shows the dialog and waits for the user. At most one name more than is allowed comes back.
fn ask(request: &FileChooserRequest) -> Result<Vec<Option<String>>> {
    let kind = request.kind();
    let open: Option<IFileOpenDialog> = match kind {
        ChooserKind::SaveFile => None,
        // SAFETY: COM is ready on this thread, and the class has this interface.
        _ => Some(unsafe { CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER) }?),
    };
    let dialog: IFileDialog = match &open {
        Some(open) => open.cast()?,
        // SAFETY: as above.
        None => unsafe { CoCreateInstance(&FileSaveDialog, None, CLSCTX_INPROC_SERVER) }?,
    };
    prepare(&dialog, request)?;
    // SAFETY: a dialog of this thread; a window that is gone by now is an error.
    unsafe { dialog.Show(owner(request.parent())) }?;
    let Some(open) = open else {
        // SAFETY: the dialog ended with a choice.
        return Ok(vec![path(&unsafe { dialog.GetResult() }?)]);
    };
    // SAFETY: as above.
    let items = unsafe { open.GetResults() }?;
    // SAFETY: a list that the dialog just gave.
    let count = unsafe { items.GetCount() }?;
    (0..count)
        .take(MAX_CHOSEN_FILES + 1)
        // SAFETY: an index below the count.
        .map(|index| Ok(path(&unsafe { items.GetItemAt(index) }?)))
        .collect()
}

fn prepare(dialog: &IFileDialog, request: &FileChooserRequest) -> Result<()> {
    // SAFETY: a dialog of this thread; each text lives until its call has returned, and the dialog
    // copies it.
    unsafe {
        dialog.SetOptions(options(request.kind()))?;
        dialog.SetTitle(&HSTRING::from(request.title()))?;
        if let Some(label) = request.accept_label() {
            dialog.SetOkButtonLabel(&HSTRING::from(words::button(label)))?;
        }
        if let Some(name) = request.suggested_name() {
            dialog.SetFileName(&HSTRING::from(name))?;
        }
    }
    if request.kind() != ChooserKind::OpenFolder && !request.filters().is_empty() {
        let texts: Vec<(HSTRING, HSTRING)> = request
            .filters()
            .iter()
            .map(|filter| (filter.label().into(), words::patterns(filter).into()))
            .collect();
        let filters: Vec<COMDLG_FILTERSPEC> = texts
            .iter()
            .map(|(label, patterns)| COMDLG_FILTERSPEC {
                pszName: PCWSTR(label.as_ptr()),
                pszSpec: PCWSTR(patterns.as_ptr()),
            })
            .collect();
        // SAFETY: the texts that the filters point to live in `texts`, which outlives the call.
        unsafe { dialog.SetFileTypes(&filters) }?;
        if request.kind() == ChooserKind::SaveFile
            && let Some(extension) = words::default_extension(request.filters())
        {
            // SAFETY: as above.
            unsafe { dialog.SetDefaultExtension(&HSTRING::from(extension)) }?;
        }
    }
    if let Some(folder) = request.current_folder() {
        let folder = HSTRING::from(folder.as_str());
        // SAFETY: a text, and no context.
        let item: Result<IShellItem> = unsafe { SHCreateItemFromParsingName(&folder, None) };
        // A folder that is gone is no reason to show nothing: Windows then picks one.
        if let Ok(item) = item {
            // SAFETY: a dialog and an item of this thread.
            let _ = unsafe { dialog.SetFolder(&item) };
        }
    }
    Ok(())
}

/// Where an item is; `None` if it is nowhere in the file system, or its name is not text.
fn path(item: &IShellItem) -> Option<String> {
    // SAFETY: an item of this thread. The text is ours and is freed once, after it was copied.
    unsafe {
        let text = item.GetDisplayName(SIGDN_FILESYSPATH).ok()?;
        let copy = text.to_string().ok();
        CoTaskMemFree(Some(text.as_ptr().cast_const().cast()));
        copy
    }
}

// --- A link --------------------------------------------------------------------------------------

/// Opens a link in the user's browser. It is `http` or `https` and nothing else
/// ([`asya_connect_platform::values::WebLink`]), so Windows never takes it for a program or a file.
fn open(request: &OpenLinkRequest) -> Result<()> {
    let link = argument(request.link().as_str())?;
    let mut asked = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        // Done when the call returns, as this program ends then; and no window of its own about
        // errors, which the main window tells.
        fMask: SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        hwnd: owner(request.parent()).unwrap_or_default(),
        lpVerb: w!("open"),
        lpFile: PCWSTR(link.as_ptr()),
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };
    // SAFETY: a structure of the size it says, whose texts live until the call has returned.
    unsafe { ShellExecuteExW(&mut asked) }
}

/// The link as Windows gets it. Windows puts it between quotation marks on the command line of the
/// browser, so one in the link would begin another argument, and a `\` at its end would take the mark's
/// meaning away. [`asya_connect_platform::values::WebLink`] has neither; it is looked at once more where
/// it matters.
fn argument(link: &str) -> Result<HSTRING> {
    if link.contains(['"', '\\']) || link.chars().any(|c| !c.is_ascii_graphic()) {
        return Err(E_INVALIDARG.into());
    }
    Ok(link.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_stays_one_argument() {
        let link = "https://login.example.org/authorize?client_id=x&state=%22y";
        assert!(argument(link).is_ok_and(|argument| argument.to_string() == link));
        for bad in [
            "https://example.org/\" --flag \"",
            "https://example.org/\\",
            "https://example.org/ --flag",
            "https://example.org/\0",
            "https://example.org/\u{201d}",
        ] {
            assert!(argument(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn what_was_chosen_is_checked_before_it_is_sent() {
        let name = |text: &str| Some(text.to_owned());
        assert!(matches!(
            answer(ChooserKind::OpenFile, vec![name(r"C:\made\up.rdp")]),
            DialogAnswer::Files(files) if files.paths().len() == 1
        ));
        let failure = |kind, names| match answer(kind, names) {
            DialogAnswer::Failed(failure, 0) => Some(failure),
            _ => None,
        };
        assert_eq!(
            failure(ChooserKind::OpenFile, vec![None]),
            Some(DesktopFailure::NotLocal)
        );
        assert_eq!(
            failure(ChooserKind::OpenFile, vec![name("relative")]),
            Some(DesktopFailure::NotLocal)
        );
        assert_eq!(
            failure(ChooserKind::OpenFile, Vec::new()),
            Some(DesktopFailure::InvalidAnswer)
        );
        assert_eq!(
            failure(
                ChooserKind::OpenFiles,
                vec![name(r"C:\made\up.rdp"); MAX_CHOSEN_FILES + 1]
            ),
            Some(DesktopFailure::TooManyFiles)
        );
    }

    #[test]
    fn a_saved_file_asks_before_it_replaces_one() {
        let has = |kind, option: FILEOPENDIALOGOPTIONS| options(kind).0 & option.0 != 0;
        assert!(has(ChooserKind::SaveFile, FOS_OVERWRITEPROMPT));
        assert!(!has(ChooserKind::SaveFile, FOS_FILEMUSTEXIST));
        assert!(has(ChooserKind::OpenFolder, FOS_PICKFOLDERS));
        assert!(has(ChooserKind::OpenFiles, FOS_ALLOWMULTISELECT));
        assert!(!has(ChooserKind::OpenFile, FOS_ALLOWMULTISELECT));
    }
}
