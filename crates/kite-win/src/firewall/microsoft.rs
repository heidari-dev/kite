//! "Block Microsoft connections": filters that keep Windows' own updates and reports and Microsoft's
//! programs offline. Edge, websites in any browser and everything of other makers stay as they are.
//!
//! They match who connects, not where to: a service by its SID, a program by its file name, a packaged
//! app by its package family. Microsoft's websites and Windows' updates share servers, so addresses would
//! cut both. The WebView2 windows of a sandboxed app run under the package of that app.
//!
//! The update services connect as whoever asked them to, so their SIDs are not in the token that a filter
//! sees. That token has the SID of no service at all, and that is what tells: a connection of
//! `svchost.exe` is let out only with the SID of a service that is not listed. BITS does the same, so its
//! downloads for a user's program are refused too.
//!
//! The sublayer is its own and holds only blocks, so whatever else decides about a connection can only be
//! made stricter. It belongs to a dynamic session: Windows removes all of it when the session is closed or
//! this process ends, however it ends. Connections that are open when the filters go up are cut with their next
//! packet, which for one that rests can be seconds later.

use super::{check, wide, Engine, Layer};
use crate::Descriptor;
use std::io;
use std::ptr::{null, null_mut};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, HANDLE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineOpen0, FwpmFilterAdd0, FwpmSubLayerAdd0, FWPM_CONDITION_ALE_APP_ID,
    FWPM_CONDITION_ALE_USER_ID, FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_SESSION0,
    FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FWP_ACTION_BLOCK, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
    FWP_MATCH_EQUAL, FWP_MATCH_PREFIX, FWP_SECURITY_DESCRIPTOR_TYPE,
};
use windows_sys::Win32::Security::{GetSecurityDescriptorLength, SidTypeWellKnownGroup};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
    RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_DEFAULT;

const SUBLAYER: GUID = GUID::from_u128(0x6b69_7465_0000_4000_8000_6d73_0000_ffff);
const NAME: &str = "Kite Microsoft block";

/// Services: updates of Windows, drivers, Defender and the Store, reports, Xbox, maps, Office.
const SERVICES: &[&str] = &[
    "wuauserv",
    "UsoSvc",
    "DoSvc",
    "WaaSMedicSvc",
    "InstallService",
    "PushToInstall",
    "LicenseManager",
    "ClipSVC",
    "DiagTrack",
    "dmwappushservice",
    "WerSvc",
    "wercplsupport",
    "DsmSvc",
    "InventorySvc",
    "PcaSvc",
    "MapsBroker",
    "XblAuthManager",
    "XblGameSave",
    "XboxNetApiSvc",
    "CDPSvc",
    "WinDefend",
    "WdNisSvc",
    "MDCoreSvc",
    "ClickToRunSvc",
];

/// What Windows runs most services in. With its folder, so that nobody else's file of that name counts.
const HOST: &str = r"system32\svchost.exe";

/// Programs by file name, wherever they are installed.
const PROGRAMS: &[&str] = &[
    // Updates of Windows and Edge.
    "sihclient.exe",
    "usoclient.exe",
    "mousocoreworker.exe",
    "wuauclt.exe",
    "wuaucltcore.exe",
    "waasmedicagent.exe",
    "microsoftedgeupdate.exe",
    "copilotupdate.exe",
    // Reports.
    "wermgr.exe",
    "werfault.exe",
    "compattelrunner.exe",
    "devicecensus.exe",
    // Defender.
    "mpcmdrun.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "mpdefendercoreservice.exe",
    // OneDrive.
    "onedrive.exe",
    "onedrivesetup.exe",
    "onedrivestandaloneupdater.exe",
    "filecoauth.exe",
    "microsoft.sharepoint.exe",
    // Office, Outlook and Teams.
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "onenote.exe",
    "onenotem.exe",
    "msaccess.exe",
    "mspub.exe",
    "officeclicktorun.exe",
    "officec2rclient.exe",
    "sdxhelper.exe",
    "msoia.exe",
    "olk.exe",
    "ms-teams.exe",
];

/// Packaged apps by family. Not here: Edge, and apps that run or sign in programs of other makers
/// (Terminal, PowerShell, WSL, Visual Studio Code, winget, the account and sign-in dialogs).
const PACKAGES: &[&str] = &[
    "MSTeams_8wekyb3d8bbwe",
    "MicrosoftTeams_8wekyb3d8bbwe",
    "MicrosoftCorporationII.MicrosoftFamily_8wekyb3d8bbwe",
    "MicrosoftCorporationII.QuickAssist_8wekyb3d8bbwe",
    "Clipchamp.Clipchamp_yxz26nhyzhsrt",
    "microsoft.windowscommunicationsapps_8wekyb3d8bbwe",
    "Microsoft.BingNews_8wekyb3d8bbwe",
    "Microsoft.BingSearch_8wekyb3d8bbwe",
    "Microsoft.BingWeather_8wekyb3d8bbwe",
    "Microsoft.Copilot_8wekyb3d8bbwe",
    "Microsoft.GamingApp_8wekyb3d8bbwe",
    "Microsoft.GetHelp_8wekyb3d8bbwe",
    "Microsoft.Getstarted_8wekyb3d8bbwe",
    "Microsoft.MicrosoftOfficeHub_8wekyb3d8bbwe",
    "Microsoft.MicrosoftPCManager_8wekyb3d8bbwe",
    "Microsoft.MicrosoftSolitaireCollection_8wekyb3d8bbwe",
    "Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe",
    "Microsoft.MicrosoftJournal_8wekyb3d8bbwe",
    "Microsoft.Office.OneNote_8wekyb3d8bbwe",
    "Microsoft.OutlookForWindows_8wekyb3d8bbwe",
    "Microsoft.Paint_8wekyb3d8bbwe",
    "Microsoft.People_8wekyb3d8bbwe",
    "Microsoft.PowerAutomateDesktop_8wekyb3d8bbwe",
    "Microsoft.ScreenSketch_8wekyb3d8bbwe",
    "Microsoft.SkypeApp_8wekyb3d8bbwe",
    "Microsoft.StartExperiencesApp_8wekyb3d8bbwe",
    "Microsoft.StorePurchaseApp_8wekyb3d8bbwe",
    "Microsoft.Todos_8wekyb3d8bbwe",
    "Microsoft.WidgetsPlatformRuntime_8wekyb3d8bbwe",
    "Microsoft.Windows.DevHome_8wekyb3d8bbwe",
    "Microsoft.Windows.Photos_8wekyb3d8bbwe",
    "Microsoft.WindowsAlarms_8wekyb3d8bbwe",
    "Microsoft.WindowsCalculator_8wekyb3d8bbwe",
    "Microsoft.WindowsCamera_8wekyb3d8bbwe",
    "Microsoft.WindowsFeedbackHub_8wekyb3d8bbwe",
    "Microsoft.WindowsMaps_8wekyb3d8bbwe",
    "Microsoft.WindowsNotepad_8wekyb3d8bbwe",
    "Microsoft.WindowsSoundRecorder_8wekyb3d8bbwe",
    "Microsoft.WindowsStore_8wekyb3d8bbwe",
    "Microsoft.Xbox.TCUI_8wekyb3d8bbwe",
    "Microsoft.XboxApp_8wekyb3d8bbwe",
    "Microsoft.XboxGameOverlay_8wekyb3d8bbwe",
    "Microsoft.XboxGamingOverlay_8wekyb3d8bbwe",
    "Microsoft.XboxIdentityProvider_8wekyb3d8bbwe",
    "Microsoft.XboxSpeechToTextOverlay_8wekyb3d8bbwe",
    "Microsoft.YourPhone_8wekyb3d8bbwe",
    "Microsoft.ZuneMusic_8wekyb3d8bbwe",
    "Microsoft.ZuneVideo_8wekyb3d8bbwe",
    "Microsoft.549981C3F5F10_8wekyb3d8bbwe",
    "Microsoft.Windows.CloudExperienceHost_cw5n1h2txyewy",
    "Microsoft.Windows.ContentDeliveryManager_cw5n1h2txyewy",
    "Microsoft.Windows.ParentalControls_cw5n1h2txyewy",
    "Microsoft.Windows.PeopleExperienceHost_cw5n1h2txyewy",
    "Microsoft.Windows.Search_cw5n1h2txyewy",
    "Microsoft.Windows.ShellExperienceHost_cw5n1h2txyewy",
    "Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy",
    "Microsoft.XboxGameCallableUI_cw5n1h2txyewy",
    "MicrosoftWindows.Client.CBS_cw5n1h2txyewy",
    "MicrosoftWindows.Client.Core_cw5n1h2txyewy",
    "MicrosoftWindows.Client.CoreAI_cw5n1h2txyewy",
    "MicrosoftWindows.Client.FileExp_cw5n1h2txyewy",
    "MicrosoftWindows.Client.Photon_cw5n1h2txyewy",
    "MicrosoftWindows.Client.WebExperience_cw5n1h2txyewy",
    "MicrosoftWindows.CrossDevice_cw5n1h2txyewy",
    "Windows.CBSPreview_cw5n1h2txyewy",
];

/// The filters, up until this is dropped.
pub struct Block {
    _engine: Engine,
}

// SAFETY: a handle to the filtering engine belongs to the process, and any thread may close it.
unsafe impl Send for Block {}

/// Puts the filters up: all of them or, with an error, none.
pub fn block() -> io::Result<Block> {
    let engine = open_dynamic()
        .map_err(|e| io::Error::new(e.kind(), format!("opening the Windows firewall: {e}")))?;
    let others = others()
        .map_err(|e| io::Error::new(e.kind(), format!("reading Windows' services: {e}")))?;
    let mut filters = vec![
        vec![Who::user(&services_sddl(&others)?)?],
        vec![Who::program(HOST), Who::user(&host_sddl(&others))?],
        vec![Who::user(&packages_sddl())?],
    ];
    filters.extend(PROGRAMS.iter().map(|name| vec![Who::program(name)]));
    let name = wide(NAME);
    engine.transaction(|h| {
        // SAFETY: plain data; all zeroes is the documented default.
        let mut sublayer: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
        sublayer.subLayerKey = SUBLAYER;
        sublayer.displayData.name = name.as_ptr().cast_mut();
        // Between the kill switch and the DNS guard. A block counts from any place.
        sublayer.weight = 0x8000;
        // SAFETY: a valid engine and sublayer; `name` outlives the call.
        check(unsafe { FwpmSubLayerAdd0(h, &sublayer, null_mut()) })?;
        for all_of in &filters {
            for layer in [Layer::Connect4, Layer::Connect6] {
                add(h, &name, layer, all_of)?;
            }
        }
        Ok(())
    })?;
    Ok(Block { _engine: engine })
}

/// What a filter matches a connection's program by.
enum Who {
    /// The end of the program's path, `\name.exe`, as bytes.
    Program(Vec<u8>),
    /// A program whose token this descriptor grants access to.
    User(Descriptor),
}

impl Who {
    fn program(name: &str) -> Self {
        // As WFP keeps paths: lower case, with the terminating zero.
        let path = wide(format!("\\{name}"));
        Self::Program(path.iter().flat_map(|c| c.to_le_bytes()).collect())
    }

    fn user(sddl: &str) -> io::Result<Self> {
        Descriptor::parse(sddl).map(Self::User)
    }
}

/// Grants access to the services by their SIDs. One that is not installed has none. The others come first:
/// with little memory, or when told to, Windows puts many services into one process, whose token has the
/// SIDs of all of them, and name lookups must not go down with an update service.
fn services_sddl(others: &str) -> io::Result<String> {
    let mut sddl = format!("O:SYG:SYD:{others}");
    for name in SERVICES {
        let account = format!("NT SERVICE\\{name}");
        if let Some(sid) = crate::account_sid(&account, SidTypeWellKnownGroup)? {
            sddl += &format!("(A;;CC;;;{sid})");
        }
    }
    Ok(sddl)
}

/// Grants access to everyone but the services that may go out.
fn host_sddl(others: &str) -> String {
    format!("O:SYG:SYD:{others}(A;;CC;;;WD)")
}

/// Denies access to each service that runs in `svchost.exe`, has a SID and is not listed: a filter with it
/// leaves them alone.
fn others() -> io::Result<String> {
    let mut denied = String::new();
    let mut lookups = false;
    for name in hosted()? {
        if SERVICES.iter().any(|s| s.eq_ignore_ascii_case(&name)) {
            continue;
        }
        let account = format!("NT SERVICE\\{name}");
        if let Some(sid) = crate::account_sid(&account, SidTypeWellKnownGroup)? {
            denied += &format!("(D;;CC;;;{sid})");
            lookups |= name.eq_ignore_ascii_case("Dnscache");
        }
    }
    // Every Windows has it. Without it here the filter would cut name lookups for all programs.
    if !lookups {
        return Err(io::Error::other(
            "the list of Windows' services is not complete",
        ));
    }
    Ok(denied)
}

/// The names of the services that run in `svchost.exe` and have a SID.
fn hosted() -> io::Result<Vec<String>> {
    let path = wide(r"SYSTEM\CurrentControlSet\Services");
    let mut key: HKEY = null_mut();
    // SAFETY: the path lives through the call and `key` is writable.
    check(unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, KEY_READ, &mut key) })?;
    let mut found = Vec::new();
    let mut index = 0;
    let result = loop {
        // The longest name a key can have, and its zero.
        let mut name = [0_u16; 256];
        let mut len = name.len() as u32;
        // SAFETY: an open key and a writable buffer of `len` characters.
        let error = unsafe {
            RegEnumKeyExW(
                key,
                index,
                name.as_mut_ptr(),
                &mut len,
                null(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if error == ERROR_NO_MORE_ITEMS {
            break Ok(found);
        }
        if let Err(e) = check(error) {
            break Err(e);
        }
        index += 1;
        if has_sid(key, &name) && in_host(key, &name) {
            found.push(String::from_utf16_lossy(&name[..len as usize]));
        }
    };
    // SAFETY: the key opened above, closed once.
    unsafe { RegCloseKey(key) };
    result
}

fn has_sid(services: HKEY, name: &[u16]) -> bool {
    let value = wide("ServiceSidType");
    let mut kind = 0_u32;
    let mut size = 4;
    // SAFETY: an open key, zero-terminated names and a writable buffer of `size` bytes.
    let error = unsafe {
        RegGetValueW(
            services,
            name.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_DWORD,
            null_mut(),
            (&raw mut kind).cast(),
            &mut size,
        )
    };
    error == NO_ERROR && kind != 0
}

fn in_host(services: HKEY, name: &[u16]) -> bool {
    let value = wide("ImagePath");
    let mut path = [0_u16; 1024];
    let mut size = size_of_val(&path) as u32;
    // SAFETY: an open key, zero-terminated names and a writable buffer of `size` bytes.
    let error = unsafe {
        RegGetValueW(
            services,
            name.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            path.as_mut_ptr().cast(),
            &mut size,
        )
    };
    let path = String::from_utf16_lossy(&path[..(size as usize / 2).min(path.len())]);
    error == NO_ERROR && path.to_lowercase().contains(HOST)
}

/// Grants access to the packages' programs, sandboxed ones too, by the attribute Windows puts into
/// the token of each.
fn packages_sddl() -> String {
    let any = format!("(WIN://SYSAPPID Any_of {{\"{}\"}})", PACKAGES.join("\",\""));
    format!("O:SYG:SYD:(XA;;CC;;;WD;{any})(XA;;CC;;;AC;{any})")
}

fn open_dynamic() -> io::Result<Engine> {
    // SAFETY: plain data; all zeroes is the documented default.
    let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    // Another program's open transaction must not hold up the tunnel for long.
    session.txnWaitTimeoutInMSec = 2000;
    let mut engine: HANDLE = null_mut();
    // SAFETY: the local engine (null server), the default authentication, a valid session and a
    // writable out value.
    check(unsafe {
        FwpmEngineOpen0(
            null(),
            RPC_C_AUTHN_DEFAULT as u32,
            null(),
            &session,
            &mut engine,
        )
    })?;
    Ok(Engine(engine))
}

/// Adds a filter that blocks what all of `all_of` match.
fn add(engine: HANDLE, name: &[u16], layer: Layer, all_of: &[Who]) -> io::Result<()> {
    let mut blobs: Vec<FWP_BYTE_BLOB> = all_of
        .iter()
        .map(|who| match who {
            Who::Program(path) => FWP_BYTE_BLOB {
                size: path.len() as u32,
                data: path.as_ptr().cast_mut(),
            },
            Who::User(sd) => FWP_BYTE_BLOB {
                // SAFETY: the descriptor is valid while `who` lives. It is self-relative, as every one
                // made from text is, so its length covers all of it.
                size: unsafe { GetSecurityDescriptorLength(sd.as_ptr()) },
                data: sd.as_ptr().cast(),
            },
        })
        .collect();
    let mut conditions: Vec<FWPM_FILTER_CONDITION0> = all_of
        .iter()
        .zip(&mut blobs)
        .map(|(who, blob)| {
            // SAFETY: plain data; all zeroes is a valid value and the fields are set below.
            let mut cond: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
            match who {
                Who::Program(_) => {
                    cond.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                    // Despite its name it compares the end of the path.
                    cond.matchType = FWP_MATCH_PREFIX;
                    cond.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
                    cond.conditionValue.Anonymous.byteBlob = blob;
                }
                Who::User(_) => {
                    cond.fieldKey = FWPM_CONDITION_ALE_USER_ID;
                    cond.matchType = FWP_MATCH_EQUAL;
                    cond.conditionValue.r#type = FWP_SECURITY_DESCRIPTOR_TYPE;
                    cond.conditionValue.Anonymous.sd = blob;
                }
            }
            cond
        })
        .collect();
    // SAFETY: plain data; all zeroes is the documented default. The weight stays automatic: there are
    // only blocks.
    let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
    filter.displayData.name = name.as_ptr().cast_mut();
    filter.layerKey = layer.key();
    filter.subLayerKey = SUBLAYER;
    filter.numFilterConditions = conditions.len() as u32;
    filter.filterCondition = conditions.as_mut_ptr();
    filter.action.r#type = FWP_ACTION_BLOCK;
    // SAFETY: `filter` and everything it points to (`conditions`, `blobs`, `all_of`, `name`) live until
    // the call returns; the system copies them.
    check(unsafe { FwpmFilterAdd0(engine, &filter, null_mut(), null_mut()) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_accepts_the_descriptors() {
        let others = others().unwrap();
        let services = services_sddl(&others).unwrap();
        // The update service is on every Windows.
        assert!(services
            .contains("(A;;CC;;;S-1-5-80-1014140700-3308905587-3330345912-272242898-93311788)"));
        Who::user(&services).unwrap();
        Who::user(&host_sddl(&others)).unwrap();
        Who::user(&packages_sddl()).unwrap();
        // Name lookups go out, and an update service is not among the others.
        assert!(others
            .contains("(D;;CC;;;S-1-5-80-859482183-879914841-863379149-1145462774-2388618682)"));
        assert!(!others.contains("1014140700-3308905587"));
    }

    #[test]
    fn a_program_is_matched_by_its_whole_file_name() {
        let Who::Program(path) = Who::program("olk.exe") else {
            unreachable!()
        };
        let want: Vec<u8> = "\\olk.exe\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(path, want);
        for name in PROGRAMS {
            assert_eq!(*name, name.to_lowercase(), "WFP keeps paths in lower case");
            assert!(name.ends_with(".exe") && !name.contains('\\'), "{name}");
        }
    }

    #[test]
    fn what_other_programs_need_is_not_listed() {
        for keep in [
            "svchost.exe",
            "lsass.exe",
            "explorer.exe",
            "msedge.exe",
            "msedgewebview2.exe",
            "code.exe",
            "git.exe",
            "winget.exe",
            "backgroundtaskhost.exe",
        ] {
            assert!(!PROGRAMS.contains(&keep), "{keep}");
        }
        for keep in [
            "Dnscache",
            "W32Time",
            "CryptSvc",
            "NlaSvc",
            "netprofm",
            "BITS",
            "Dhcp",
            "TokenBroker",
        ] {
            assert!(!SERVICES.contains(&keep), "{keep}");
        }
        for keep in [
            "MicrosoftEdge",
            "WindowsTerminal",
            "PowerShell",
            "VisualStudio",
            "WindowsSubsystemForLinux",
            "DesktopAppInstaller",
            "AAD.BrokerPlugin",
            "AccountsControl",
            "CredDialogHost",
            "CaptivePortal",
        ] {
            assert!(!PACKAGES.iter().any(|p| p.contains(keep)), "{keep}");
        }
    }
}
