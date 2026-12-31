!define PRODUCT_NAME "ProxyVane"
!define PRODUCT_VERSION "0.1.0"
!define PRODUCT_PUBLISHER "ShuangxingTian"
!define PRODUCT_WEB_SITE "https://github.com/ShuangxingTian/proxy-vane"
!define PRODUCT_UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${PRODUCT_NAME}"
!define PRODUCT_UNINST_ROOT_KEY "HKLM"

Unicode True

; Version Information
VIProductVersion "0.1.0.0"
VIAddVersionKey "ProductName" "${PRODUCT_NAME}"
VIAddVersionKey "ProductVersion" "${PRODUCT_VERSION}"
VIAddVersionKey "CompanyName" "${PRODUCT_PUBLISHER}"
VIAddVersionKey "LegalCopyright" "Copyright (c) 2025 Anof-cyber/InterceptSuite; Copyright (c) 2026 ShuangxingTian"
VIAddVersionKey "FileDescription" "${PRODUCT_NAME} Setup"
VIAddVersionKey "FileVersion" "${PRODUCT_VERSION}"
VIAddVersionKey "Comments" "Cross-platform per-application proxy router"

!include "MUI2.nsh"

SetCompressor /SOLID lzma
SetCompressorDictSize 64

Name "${PRODUCT_NAME} ${PRODUCT_VERSION}"
OutFile "ProxyVane-Setup-${PRODUCT_VERSION}.exe"
InstallDir "$PROGRAMFILES64\${PRODUCT_NAME}"
InstallDirRegKey HKLM "${PRODUCT_UNINST_KEY}" "InstallLocation"
RequestExecutionLevel admin

!define MUI_ABORTWARNING
!define MUI_ICON "..\..\desktop-tauri\icons\icon.ico"
!define MUI_UNICON "..\..\desktop-tauri\icons\icon.ico"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "..\..\LICENSE"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES

; Finish page offers to launch ProxyVane through Explorer so it runs as a normal user.
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_FUNCTION LaunchAppAsUser
!define MUI_FINISHPAGE_RUN_TEXT "Run ProxyVane now"
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Function LaunchAppAsUser
  Exec '"$WINDIR\explorer.exe" "$INSTDIR\ProxyVane.exe"'
FunctionEnd

!macro StopServiceAndWait TAG SVC_NAME MAX_ITERS
  nsExec::Exec 'cmd /c sc query "${SVC_NAME}" | findstr /I /L /C:"RUNNING" /C:"STOP_PENDING" /C:"START_PENDING"'
  Pop $0
  StrCmp $0 "0" 0 _stop_done_${TAG}
    nsExec::ExecToLog 'sc stop "${SVC_NAME}"'
    Pop $0
    StrCpy $2 0
  _stop_loop_${TAG}:
    Sleep 500
    nsExec::Exec 'cmd /c sc query "${SVC_NAME}" | findstr /I /L /C:"RUNNING" /C:"STOP_PENDING" /C:"START_PENDING"'
    Pop $0
    StrCmp $0 "0" 0 _stop_done_${TAG}
    IntOp $2 $2 + 1
    IntCmp $2 ${MAX_ITERS} _stop_done_${TAG} _stop_loop_${TAG} _stop_done_${TAG}
  _stop_done_${TAG}:
!macroend

!macro WaitServiceDeleted TAG SVC_NAME MAX_ITERS
  StrCpy $2 0
_wait_del_loop_${TAG}:
  nsExec::Exec 'sc query "${SVC_NAME}"'
  Pop $0
  StrCmp $0 "0" 0 _wait_del_done_${TAG}
  Sleep 200
  IntOp $2 $2 + 1
  IntCmp $2 ${MAX_ITERS} _wait_del_done_${TAG} _wait_del_loop_${TAG} _wait_del_done_${TAG}
_wait_del_done_${TAG}:
!macroend

!macro DeleteStoppedWinDivert TAG
  ; Only delete the WinDivert service registration after it has fully stopped.
  ; Deleting while RUNNING/STOP_PENDING or removing the registry key while loaded
  ; leaves the kernel image locked and can wedge SCM into a stale/disabled state.
  nsExec::Exec 'cmd /c sc query WinDivert | findstr /I /L /C:"RUNNING" /C:"STOP_PENDING" /C:"START_PENDING"'
  Pop $0
  StrCmp $0 "0" _del_wd_done_${TAG}
  nsExec::Exec 'sc query WinDivert'
  Pop $0
  StrCmp $0 "0" 0 _del_wd_done_${TAG}
    nsExec::ExecToLog 'sc delete WinDivert'
    Pop $0
    !insertmacro WaitServiceDeleted wd_${TAG} WinDivert 15
  _del_wd_done_${TAG}:
!macroend

Section "MainSection" SEC01
  ; Only inspect and close ProxyVane's own processes (never touch any legacy ProxyBridge install).
  nsExec::Exec 'cmd /c tasklist /NH | findstr /I /L /C:"ProxyVane.exe" /C:"proxyvane-cli.exe"'
  Pop $0
  StrCmp $0 "0" 0 install_proceed
    IfSilent install_kill
    MessageBox MB_YESNO|MB_ICONQUESTION "ProxyVane is currently running and must be closed to continue the installation.$\n$\nClose ProxyVane now and continue?$\n$\nYes  -  close ProxyVane and install$\nNo   -  cancel and close the installer" IDYES install_kill IDNO install_abort
    install_abort:
      Quit
    install_kill:
      nsExec::ExecToLog 'taskkill /F /IM ProxyVane.exe'
      Pop $0
      nsExec::ExecToLog 'taskkill /F /IM proxyvane-cli.exe'
      Pop $0
      Sleep 1500
  install_proceed:

  ; Stop only ProxyVane's own service and wait until it actually stops before touching
  ; WinDivert or replacing binaries (pb_teardown_engine may take >1.5 s).
  !insertmacro StopServiceAndWait install_svc ProxyVaneSvc 30
  nsExec::Exec 'cmd /c sc query ProxyVaneSvc | findstr /I /L /C:"RUNNING" /C:"STOP_PENDING" /C:"START_PENDING"'
  Pop $0
  StrCmp $0 "0" 0 install_svc_stopped
    nsExec::ExecToLog 'taskkill /F /IM ProxyVaneSvc.exe'
    Pop $0
    Sleep 1000
  install_svc_stopped:

  ; Only stop/reset WinDivert proactively if no coexisting ProxyBridgeSvc is running.
  ; Note: ProxyBridgeSvc is AUTO_START and stays RUNNING even when idle; the WinDivert64.sys
  ; staging logic below preserves an already-loaded identical driver without disturbing it.
  nsExec::Exec 'cmd /c sc query ProxyBridgeSvc | findstr /I /L /C:"RUNNING"'
  Pop $0
  StrCmp $0 "0" skip_windivert_reset
    !insertmacro StopServiceAndWait install_wd WinDivert 20
    !insertmacro DeleteStoppedWinDivert install_wd
  skip_windivert_reset:

  SetOutPath "$INSTDIR"
  SetOverwrite on

  File "..\output\ProxyVane.exe"
  File "..\output\proxyvane-cli.exe"
  File "..\output\ProxyVaneCore.dll"
  File "..\output\ProxyVaneSvc.exe"
  File "..\output\WinDivert.dll"
  File "..\output\LICENSE"
  File "..\output\THIRD_PARTY_NOTICES.md"

  ; Stage WinDivert64.sys in $PLUGINSDIR first so an already-loaded, byte-identical driver
  ; (e.g. kept running from $INSTDIR\WinDivert64.sys while ProxyBridgeSvc coexists) does not
  ; fail with "Error opening file for writing".
  InitPluginsDir
  SetOutPath "$PLUGINSDIR"
  File "..\output\WinDivert64.sys"
  SetOutPath "$INSTDIR"

  IfFileExists "$INSTDIR\WinDivert64.sys" 0 windivert_sys_copy
  nsExec::Exec 'fc /b "$PLUGINSDIR\WinDivert64.sys" "$INSTDIR\WinDivert64.sys"'
  Pop $0
  StrCmp $0 "0" 0 windivert_sys_copy
    DetailPrint "WinDivert64.sys is already up to date; keeping existing file."
    Goto windivert_sys_done

  windivert_sys_copy:
    StrCpy $3 "$PLUGINSDIR\WinDivert64.sys"
    StrCpy $4 "$INSTDIR\WinDivert64.sys"
    System::Call 'kernel32::CopyFileW(w r3, w r4, i 0) i .r0 ?e'
    Pop $5
    IntCmp $0 0 0 windivert_sys_done windivert_sys_done

    ; Copy failed (target driver is locked or blocked). If ProxyBridge UI/CLI are not active,
    ; attempt a safe WinDivert unload once (an idle AUTO_START ProxyBridgeSvc holds no handles)
    ; and retry before prompting the user.
    nsExec::Exec 'cmd /c tasklist /NH | findstr /I /L /C:"ProxyBridge.exe" /C:"ProxyBridge_CLI.exe"'
    Pop $0
    StrCmp $0 "0" windivert_sys_prompt
      !insertmacro StopServiceAndWait install_wd_retry WinDivert 20
      !insertmacro DeleteStoppedWinDivert install_wd_retry
      System::Call 'kernel32::CopyFileW(w r3, w r4, i 0) i .r0 ?e'
      Pop $5
      IntCmp $0 0 0 windivert_sys_done windivert_sys_done

  windivert_sys_prompt:
    DetailPrint "Failed to write $INSTDIR\WinDivert64.sys (Win32 error $5)."
    IfSilent windivert_sys_abort
    MessageBox MB_ABORTRETRYIGNORE|MB_ICONEXCLAMATION "Error opening file for writing (Win32 error $5):$\n$\n$INSTDIR\WinDivert64.sys$\n$\nThe WinDivert kernel driver may still be loaded by another application (such as ProxyBridge), or blocked by antivirus software.$\n$\nClose any other WinDivert application or allow WinDivert64.sys in your antivirus, then click Retry." IDRETRY windivert_sys_copy IDIGNORE windivert_sys_done
  windivert_sys_abort:
    Delete "$PLUGINSDIR\WinDivert64.sys"
    Abort

  windivert_sys_done:
    Delete "$PLUGINSDIR\WinDivert64.sys"

  ; Lock down $INSTDIR so ordinary users cannot tamper with binaries run by SYSTEM.
  nsExec::ExecToLog 'icacls "$INSTDIR" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX"'

  ; Register ProxyVaneSvc cleanly with restricted ACL (interactive users may start, never reconfigure/stop).
  nsExec::ExecToLog 'sc delete ProxyVaneSvc'
  Pop $0
  !insertmacro WaitServiceDeleted install_svc_del ProxyVaneSvc 15
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name=all program="$INSTDIR\ProxyVaneSvc.exe"'
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name=all program="$INSTDIR\ProxyVane.exe"'
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name=all program="$INSTDIR\proxyvane-cli.exe"'
  nsExec::ExecToLog 'sc create ProxyVaneSvc binPath= "\"$INSTDIR\ProxyVaneSvc.exe\"" start= auto DisplayName= "ProxyVane Service"'
  nsExec::ExecToLog 'sc description ProxyVaneSvc "Privileged traffic-redirection engine for ProxyVane. Lets the ProxyVane app run without administrator rights."'
  nsExec::ExecToLog 'sc sdset ProxyVaneSvc "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWRPLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"'
  nsExec::ExecToLog '"$INSTDIR\ProxyVaneSvc.exe" --setup-users'
  Pop $0
  nsExec::ExecToLog 'sc start ProxyVaneSvc'
  Pop $0

  ; Verify ProxyVaneSvc.exe is still present and ProxyVaneSvc reached RUNNING
  ; (antivirus/Defender may quarantine an unsigned ProxyVaneSvc.exe and delete its service).
  StrCpy $2 0
  verify_svc_loop:
    nsExec::Exec 'cmd /c sc query ProxyVaneSvc | findstr /I /L /C:"RUNNING"'
    Pop $0
    StrCmp $0 "0" verify_svc_ok
    Sleep 500
    IntOp $2 $2 + 1
    IntCmp $2 10 verify_svc_failed verify_svc_loop verify_svc_failed

  verify_svc_failed:
    IfFileExists "$INSTDIR\ProxyVaneSvc.exe" verify_svc_not_running
      DetailPrint "WARNING: $INSTDIR\ProxyVaneSvc.exe is missing (likely quarantined by antivirus)."
      IfSilent verify_svc_ok
      MessageBox MB_OK|MB_ICONEXCLAMATION "ProxyVane files were extracted, but ProxyVaneSvc.exe was removed or blocked (most likely quarantined by Windows Defender / antivirus).$\n$\nRestore/allow $INSTDIR\ProxyVaneSvc.exe in your antivirus protection history (or exclude $INSTDIR), then run this installer again as Administrator."
      Goto verify_svc_ok

  verify_svc_not_running:
    DetailPrint "WARNING: ProxyVaneSvc failed to register or start."
    IfSilent verify_svc_ok
    MessageBox MB_OK|MB_ICONEXCLAMATION "ProxyVane files were installed, but the ProxyVaneSvc background service could not be registered or started.$\n$\nThis is usually caused by antivirus software blocking ProxyVaneSvc.exe. Allow $INSTDIR in your antivirus and run this installer again as Administrator."

  verify_svc_ok:

  CreateDirectory "$SMPROGRAMS\${PRODUCT_NAME}"
  CreateShortCut "$SMPROGRAMS\${PRODUCT_NAME}\${PRODUCT_NAME}.lnk" "$INSTDIR\ProxyVane.exe" "" "$INSTDIR\ProxyVane.exe" 0
  CreateShortCut "$DESKTOP\${PRODUCT_NAME}.lnk" "$INSTDIR\ProxyVane.exe" "" "$INSTDIR\ProxyVane.exe" 0
  System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0, i 0, i 0)'

  ; Add to PATH using EnVar plugin
  EnVar::SetHKLM
  EnVar::AddValue "PATH" "$INSTDIR"
  Pop $0

  SendMessage ${HWND_BROADCAST} ${WM_WININICHANGE} 0 "STR:Environment" /TIMEOUT=5000
SectionEnd

Section -Post
  WriteUninstaller "$INSTDIR\uninst.exe"
  WriteRegStr HKLM "${PRODUCT_UNINST_KEY}" "DisplayName" "$(^Name)"
  WriteRegStr HKLM "${PRODUCT_UNINST_KEY}" "UninstallString" "$INSTDIR\uninst.exe"
  WriteRegStr HKLM "${PRODUCT_UNINST_KEY}" "DisplayIcon" "$INSTDIR\ProxyVane.exe"
  WriteRegStr HKLM "${PRODUCT_UNINST_KEY}" "DisplayVersion" "${PRODUCT_VERSION}"
  WriteRegStr HKLM "${PRODUCT_UNINST_KEY}" "URLInfoAbout" "${PRODUCT_WEB_SITE}"
  WriteRegStr HKLM "${PRODUCT_UNINST_KEY}" "Publisher" "${PRODUCT_PUBLISHER}"
  WriteRegStr HKLM "${PRODUCT_UNINST_KEY}" "InstallLocation" "$INSTDIR"
SectionEnd

Section Uninstall
  nsExec::Exec 'cmd /c tasklist /NH | findstr /I /L /C:"ProxyVane.exe" /C:"proxyvane-cli.exe"'
  Pop $0
  StrCmp $0 "0" 0 uninst_proceed
    IfSilent uninst_kill
    MessageBox MB_YESNO|MB_ICONQUESTION "ProxyVane is currently running.$\n$\nClose it and continue the uninstall?$\n$\nYes  -  close ProxyVane and remove all files now$\nNo   -  continue without closing (some files may be removed only after a reboot)" IDYES uninst_kill IDNO uninst_proceed
    uninst_kill:
      nsExec::ExecToLog 'taskkill /F /IM ProxyVane.exe'
      Pop $0
      nsExec::ExecToLog 'taskkill /F /IM proxyvane-cli.exe'
      Pop $0
      Sleep 1500
  uninst_proceed:

  ; Remove ONLY ProxyVane's own service, local group, registry keys, and firewall rules.
  !insertmacro StopServiceAndWait uninst_svc ProxyVaneSvc 30
  nsExec::Exec 'cmd /c sc query ProxyVaneSvc | findstr /I /L /C:"RUNNING" /C:"STOP_PENDING" /C:"START_PENDING"'
  Pop $0
  StrCmp $0 "0" 0 uninst_svc_stopped
    nsExec::ExecToLog 'taskkill /F /IM ProxyVaneSvc.exe'
    Pop $0
    Sleep 1000
  uninst_svc_stopped:
  nsExec::ExecToLog 'sc delete ProxyVaneSvc'
  Pop $0
  !insertmacro WaitServiceDeleted uninst_svc_del ProxyVaneSvc 15
  nsExec::ExecToLog 'net localgroup "ProxyVane Users" /delete'
  DeleteRegKey HKLM "SOFTWARE\ProxyVane\AllowedSids"
  DeleteRegKey /ifempty HKLM "SOFTWARE\ProxyVane"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "ProxyVane"
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name=all program="$INSTDIR\ProxyVaneSvc.exe"'
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name=all program="$INSTDIR\ProxyVane.exe"'
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name=all program="$INSTDIR\proxyvane-cli.exe"'

  ; Only stop/delete the shared WinDivert kernel driver proactively if ProxyBridgeSvc is not installed.
  nsExec::Exec 'sc query ProxyBridgeSvc'
  Pop $0
  StrCmp $0 "0" skip_windivert_uninst
    !insertmacro StopServiceAndWait uninst_wd WinDivert 20
    !insertmacro DeleteStoppedWinDivert uninst_wd
  skip_windivert_uninst:

  Delete "$INSTDIR\ProxyVane.exe"
  Delete "$INSTDIR\proxyvane-cli.exe"
  Delete "$INSTDIR\ProxyVaneCore.dll"
  Delete "$INSTDIR\ProxyVaneSvc.exe"
  Delete "$INSTDIR\WinDivert.dll"
  Delete "$INSTDIR\WinDivert64.sys"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\THIRD_PARTY_NOTICES.md"
  Delete "$INSTDIR\uninst.exe"

  ; If WinDivert64.sys is still locked (loaded from $INSTDIR while ProxyBridgeSvc is installed),
  ; safely unload WinDivert when ProxyBridge UI/CLI are idle, or defer deletion until reboot so
  ; uninstall never leaves a permanent locked driver blocking future reinstalls.
  IfFileExists "$INSTDIR\WinDivert64.sys" 0 uninst_wd_removed
    nsExec::Exec 'cmd /c tasklist /NH | findstr /I /L /C:"ProxyBridge.exe" /C:"ProxyBridge_CLI.exe"'
    Pop $0
    StrCmp $0 "0" uninst_wd_reboot
      !insertmacro StopServiceAndWait uninst_wd_retry WinDivert 20
      !insertmacro DeleteStoppedWinDivert uninst_wd_retry
      Delete "$INSTDIR\WinDivert64.sys"
      IfFileExists "$INSTDIR\WinDivert64.sys" 0 uninst_wd_removed
    uninst_wd_reboot:
      Delete /REBOOTOK "$INSTDIR\WinDivert64.sys"
      RMDir /REBOOTOK "$INSTDIR"
      Goto uninst_dir_done
  uninst_wd_removed:
    RMDir "$INSTDIR"
  uninst_dir_done:

  Delete "$SMPROGRAMS\${PRODUCT_NAME}\${PRODUCT_NAME}.lnk"
  Delete "$DESKTOP\${PRODUCT_NAME}.lnk"
  RMDir "$SMPROGRAMS\${PRODUCT_NAME}"

  EnVar::SetHKLM
  EnVar::DeleteValue "PATH" "$INSTDIR"
  Pop $0

  SendMessage ${HWND_BROADCAST} ${WM_WININICHANGE} 0 "STR:Environment" /TIMEOUT=5000

  DeleteRegKey ${PRODUCT_UNINST_ROOT_KEY} "${PRODUCT_UNINST_KEY}"
  SetAutoClose true
SectionEnd
