//! "Block Microsoft connections": filters that keep Windows' own updates and reports and Microsoft's
//! programs offline. Edge, websites in any browser and everything of other makers stay as they are.
//!
//! They match who connects, not where to: a service by its SID, a program by its file name, a packaged
//! app by its package family. Microsoft's websites and Windows' updates share servers, so addresses would
//! cut both. A service in a shared `svchost.exe` still has a SID of its own, and the WebView2 windows of a
//! sandboxed app run under the package of that app.
//!
//! The sublayer is its own and holds only blocks, so whatever else decides about a connection can only be
//! made stricter. It belongs to a dynamic session: Windows removes all of it when the session is closed or
//! this process ends, however it ends. Connections that are open when the filters go up are cut.

use super::{check, wide, Engine, Layer};
use crate::Descriptor;
use std::io;
use std::ptr::{null, null_mut};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineOpen0, FwpmFilterAdd0, FwpmSubLayerAdd0, FWPM_CONDITION_ALE_APP_ID,
    FWPM_CONDITION_ALE_USER_ID, FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_SESSION0,
    FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FWP_ACTION_BLOCK, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
    FWP_MATCH_EQUAL, FWP_MATCH_PREFIX, FWP_SECURITY_DESCRIPTOR_TYPE,
};
use windows_sys::Win32::Security::{GetSecurityDescriptorLength, SidTypeWellKnownGroup};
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
    let mut who = vec![Who::user(&services_sddl()?)?, Who::user(&packages_sddl())?];
    who.extend(PROGRAMS.iter().map(|name| Who::program(name)));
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
        for who in &who {
            for layer in [Layer::Connect4, Layer::Connect6] {
                add(h, &name, layer, who)?;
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

/// Grants access to the services by their SIDs. One that is not installed has none.
fn services_sddl() -> io::Result<String> {
    let mut sddl = String::from("O:SYG:SYD:");
    for name in SERVICES {
        let account = format!("NT SERVICE\\{name}");
        if let Some(sid) = crate::account_sid(&account, SidTypeWellKnownGroup)? {
            sddl += &format!("(A;;CC;;;{sid})");
        }
    }
    Ok(sddl)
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

fn add(engine: HANDLE, name: &[u16], layer: Layer, who: &Who) -> io::Result<()> {
    let (size, data) = match who {
        Who::Program(path) => (path.len() as u32, path.as_ptr().cast_mut()),
        // SAFETY: the descriptor is valid while `who` lives. It is self-relative, as every one made
        // from text is, so its length covers all of it.
        Who::User(sd) => (
            unsafe { GetSecurityDescriptorLength(sd.as_ptr()) },
            sd.as_ptr().cast(),
        ),
    };
    let mut blob = FWP_BYTE_BLOB { size, data };
    // SAFETY: plain data; all zeroes is a valid value and the fields are set below.
    let mut cond: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
    match who {
        Who::Program(_) => {
            cond.fieldKey = FWPM_CONDITION_ALE_APP_ID;
            // Despite its name it compares the end of the path.
            cond.matchType = FWP_MATCH_PREFIX;
            cond.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
            cond.conditionValue.Anonymous.byteBlob = &mut blob;
        }
        Who::User(_) => {
            cond.fieldKey = FWPM_CONDITION_ALE_USER_ID;
            cond.matchType = FWP_MATCH_EQUAL;
            cond.conditionValue.r#type = FWP_SECURITY_DESCRIPTOR_TYPE;
            cond.conditionValue.Anonymous.sd = &mut blob;
        }
    }
    // SAFETY: plain data; all zeroes is the documented default. The weight stays automatic: there are
    // only blocks.
    let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
    filter.displayData.name = name.as_ptr().cast_mut();
    filter.layerKey = layer.key();
    filter.subLayerKey = SUBLAYER;
    filter.numFilterConditions = 1;
    filter.filterCondition = &mut cond;
    filter.action.r#type = FWP_ACTION_BLOCK;
    // SAFETY: `filter` and everything it points to (`cond`, `blob`, `who`, `name`) live until the call
    // returns; the system copies them.
    check(unsafe { FwpmFilterAdd0(engine, &filter, null_mut(), null_mut()) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_accepts_the_descriptors() {
        let services = services_sddl().unwrap();
        // The update service is on every Windows.
        assert!(services
            .contains("(A;;CC;;;S-1-5-80-1014140700-3308905587-3330345912-272242898-93311788)"));
        Who::user(&services).unwrap();
        Who::user(&packages_sddl()).unwrap();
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
