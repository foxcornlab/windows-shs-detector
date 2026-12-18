/*
 * Settings Handler Substitution (SHS) YARA Detection Rules
 * Repository: foxcorn-shs-research (Foxcorn Lab)
 * Originator credit: 0x12 Dark Development (S12)
 *   https://blog.0x12darkdev.net/posts/fake-windows-update-injector
 */

rule FakeWindowsUpdateHandlerProxy
{
    meta:
        author = "Foxcorn Lab"
        description = "Detects a proxy DLL targeting MusUpdateHandlers.dll for spoofed Windows Update entries"
        reference = "https://blog.0x12darkdev.net/posts/fake-windows-update-injector"
        date = "2026-12-18"
        tlp = "WHITE"

    strings:
        $real_dll        = "MusUpdateHandlers_real.dll" wide ascii
        $export_a        = "GetSetting" ascii
        $export_b        = "DllCanUnloadNow" ascii
        $status3         = "UpdateStatus3" ascii
        $prop_desc       = "UpdateStatusDescription" ascii
        $prop_sub        = "UpdateSubStatusText" ascii
        $prop_btn        = "CheckOnlineMUButtonText" ascii
        $flag_has        = "HasUpdateStatus" ascii
        $flag_show       = "ShouldShowUpdateAction" ascii
        $pv_class        = "Windows.Foundation.PropertyValue" wide
        $api_roget       = "RoGetActivationFactory" ascii
        $api_download    = "URLDownloadToFileW" ascii
        $btn_original    = "Check for updates" wide
        $btn_replacement = "Install Update" wide

    condition:
        uint16(0) == 0x5A4D and
        filesize < 4MB and
        $real_dll and
        $export_a and $export_b and
        $status3 and
        2 of ($prop_*) and
        1 of ($flag_*) and
        ($pv_class or $api_roget) and
        ($api_download or ($btn_original and $btn_replacement))
}

rule FakeWindowsUpdateHandlerProxy_Wide
{
    meta:
        author = "Foxcorn Lab"
        description = "Fallback wide-character signature for Windows Update handler proxy binaries"
        date = "2026-12-18"

    strings:
        $status3_w      = "UpdateStatus3" wide
        $real_dll_w     = "MusUpdateHandlers_real.dll" wide
        $api_download_w = "URLDownloadToFileW" wide

    condition:
        uint16(0) == 0x5A4D and all of them
}

rule SHS_Generic_SettingsHandlerProxy
{
    meta:
        author = "Foxcorn Lab"
        description = "Generalizes detection to any Windows Settings Handler Substitution proxy forwarding *Handlers*_real.dll"
        date = "2026-12-18"
        tlp = "WHITE"

    strings:
        $export_getsetting = "GetSetting" ascii
        $backup_handler_a  = /Handlers[A-Za-z0-9_]{0,12}_real\.dll/ ascii wide
        $ro_factory        = "RoGetActivationFactory" ascii
        $pv_factory        = "Windows.Foundation.PropertyValue" wide ascii
        $vprotect          = "VirtualProtect" ascii
        $exec_urlmon       = "URLDownloadToFileW" ascii
        $exec_proc         = "CreateProcessW" ascii

    condition:
        uint16(0) == 0x5A4D and
        filesize < 6MB and
        $export_getsetting and
        $backup_handler_a and
        ($ro_factory or $pv_factory) and
        $vprotect and
        ($exec_urlmon or $exec_proc)
}
