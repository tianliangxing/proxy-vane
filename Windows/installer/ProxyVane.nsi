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

Section "MainSection" SEC01
  ; Only inspect and close ProxyVane's own processes (never touch any legacy ProxyBridge install).
  nsExec::ExecToStack 'cmd /c tasklist /FI "IMAGENAME eq ProxyVane.exe" /NH | findstr /I "ProxyVane.exe"'
  Pop $0
  Pop $1
  StrCmp $0 "0" 0 install_proceed
    MessageBox MB_YESNO|MB_ICONQUESTION "ProxyVane is currently running and must be closed to continue the installation.$\n$\nClose ProxyVane now and continue?$\n$\nYes  -  close ProxyVane and install$\nNo   -  cancel and close the installer" IDYES install_kill IDNO install_abort
    install_abort:
      Quit
    install_kill:
      nsExec::ExecToLog 'taskkill /F /IM ProxyVane.exe'
      nsExec::ExecToLog 'taskkill /F /IM proxyvane-cli.exe'
      Sleep 1500
  install_proceed:

  ; Stop only ProxyVane's own service before replacing binaries.
  nsExec::ExecToLog 'sc stop ProxyVaneSvc'
  Sleep 1500

  ; Only stop/reset WinDivert if no other service (e.g. a coexisting ProxyBridgeSvc) is running.
  nsExec::ExecToStack 'cmd /c sc query ProxyBridgeSvc | findstr /I "RUNNING"'
  Pop $0
  Pop $1
  StrCmp $0 "0" skip_windivert_reset
    nsExec::ExecToLog 'sc stop WinDivert'
    nsExec::ExecToLog 'sc delete WinDivert'
    DeleteRegKey HKLM "SYSTEM\CurrentControlSet\Services\WinDivert"
    Sleep 1000
  skip_windivert_reset:

  SetOutPath "$INSTDIR"
  SetOverwrite on

  File "..\output\ProxyVane.exe"
  File "..\output\proxyvane-cli.exe"
  File "..\output\ProxyVaneCore.dll"
  File "..\output\ProxyVaneSvc.exe"
  File "..\output\WinDivert.dll"
  File "..\output\WinDivert64.sys"
  File "..\output\LICENSE"
  File "..\output\THIRD_PARTY_NOTICES.md"

  ; Lock down $INSTDIR so ordinary users cannot tamper with binaries run by SYSTEM.
  nsExec::ExecToLog 'icacls "$INSTDIR" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX"'

  ; Register ProxyVaneSvc cleanly with restricted ACL (interactive users may start, never reconfigure/stop).
  nsExec::ExecToLog 'sc delete ProxyVaneSvc'
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name=all program="$INSTDIR\ProxyVaneSvc.exe"'
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name=all program="$INSTDIR\ProxyVane.exe"'
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name=all program="$INSTDIR\proxyvane-cli.exe"'
  nsExec::ExecToLog 'sc create ProxyVaneSvc binPath= "\"$INSTDIR\ProxyVaneSvc.exe\"" start= auto DisplayName= "ProxyVane Service"'
  nsExec::ExecToLog 'sc description ProxyVaneSvc "Privileged traffic-redirection engine for ProxyVane. Lets the ProxyVane app run without administrator rights."'
  nsExec::ExecToLog 'sc sdset ProxyVaneSvc "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWRPLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"'
  nsExec::ExecToLog '"$INSTDIR\ProxyVaneSvc.exe" --setup-users'
  nsExec::ExecToLog 'sc start ProxyVaneSvc'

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
  nsExec::ExecToStack 'cmd /c tasklist /FI "IMAGENAME eq ProxyVane.exe" /NH | findstr /I "ProxyVane.exe"'
  Pop $0
  Pop $1
  StrCmp $0 "0" 0 uninst_proceed
    MessageBox MB_YESNO|MB_ICONQUESTION "ProxyVane is currently running.$\n$\nClose it and continue the uninstall?$\n$\nYes  -  close ProxyVane and remove all files now$\nNo   -  continue without closing (some files may be removed only after a reboot)" IDYES uninst_kill IDNO uninst_proceed
    uninst_kill:
      nsExec::ExecToLog 'taskkill /F /IM ProxyVane.exe'
      nsExec::ExecToLog 'taskkill /F /IM proxyvane-cli.exe'
      Sleep 1500
  uninst_proceed:

  ; Remove ONLY ProxyVane's own service, local group, registry keys, and firewall rules.
  nsExec::ExecToLog 'sc stop ProxyVaneSvc'
  Sleep 1500
  nsExec::ExecToLog 'sc delete ProxyVaneSvc'
  nsExec::ExecToLog 'net localgroup "ProxyVane Users" /delete'
  DeleteRegKey HKLM "SOFTWARE\ProxyVane\AllowedSids"
  DeleteRegKey /ifempty HKLM "SOFTWARE\ProxyVane"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "ProxyVane"
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name=all program="$INSTDIR\ProxyVaneSvc.exe"'
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name=all program="$INSTDIR\ProxyVane.exe"'
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name=all program="$INSTDIR\proxyvane-cli.exe"'

  ; Only stop/delete the shared WinDivert kernel driver if ProxyBridgeSvc is not installed.
  nsExec::ExecToStack 'cmd /c sc query ProxyBridgeSvc'
  Pop $0
  Pop $1
  StrCmp $0 "0" skip_windivert_uninst
    nsExec::ExecToLog 'sc stop WinDivert'
    nsExec::ExecToLog 'sc delete WinDivert'
    DeleteRegKey HKLM "SYSTEM\CurrentControlSet\Services\WinDivert"
    Sleep 500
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

  Delete "$SMPROGRAMS\${PRODUCT_NAME}\${PRODUCT_NAME}.lnk"
  Delete "$DESKTOP\${PRODUCT_NAME}.lnk"
  RMDir "$SMPROGRAMS\${PRODUCT_NAME}"
  RMDir "$INSTDIR"

  EnVar::SetHKLM
  EnVar::DeleteValue "PATH" "$INSTDIR"
  Pop $0

  SendMessage ${HWND_BROADCAST} ${WM_WININICHANGE} 0 "STR:Environment" /TIMEOUT=5000

  DeleteRegKey ${PRODUCT_UNINST_ROOT_KEY} "${PRODUCT_UNINST_KEY}"
  SetAutoClose true
SectionEnd
