// NetFreedom - open, local, reversible access to the open Internet.
// Copyright (C) 2026 Sergey (PsyGioX) <https://github.com/PsyGioX>
// Project home: https://github.com/PsyGioX/NetFreedom
//
// SPDX-License-Identifier: GPL-3.0-only
//
// This program is free software: you can redistribute it and/or modify it under
// the terms of the GNU General Public License as published by the Free Software
// Foundation, version 3 of the License.
//
// This program is distributed in the hope that it will be useful, but WITHOUT
// ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
// FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License along with
// this program. If not, see <https://www.gnu.org/licenses/>.

//! Full uninstall (no helper scripts: everything is done by the executable itself).
//! Services, processes, registry and the folder-safety logic are native; only the Defender
//! exclusion cleanup still needs PowerShell (there is no stable native API for it).

use std::fs;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::paths::Layout;
use crate::safety;
use crate::sys::{self, KeyDelete, Removal};
use crate::ui;
use crate::util::extract_guid;
use crate::warp::Warp;
use crate::windivert;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const DEFENDER_PS: &str = r#"
try {
    $full = [System.IO.Path]::GetFullPath($env:NF_ROOT).TrimEnd('\')
    $pref = Get-MpPreference
    $removed = 0
    foreach ($e in @($pref.ExclusionPath)) {
        if ($e -and (($e.TrimEnd('\') -ieq $full) -or $e.StartsWith($full + '\', [System.StringComparison]::OrdinalIgnoreCase))) {
            Remove-MpPreference -ExclusionPath $e
            Write-Host "  [OK] Defender path exclusion removed: $e"
            $removed++
        }
    }
    foreach ($e in @($pref.ExclusionProcess)) {
        if ($e -and $e.StartsWith($full + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
            Remove-MpPreference -ExclusionProcess $e
            Write-Host "  [OK] Defender process exclusion removed: $e"
            $removed++
        }
    }
    if ($removed -eq 0) { Write-Host '  [--] no Defender exclusions point to this folder' }
} catch {
    Write-Host '  [--] Microsoft Defender settings are not available (third-party antivirus?) - check its exclusions manually'
}
"#;

fn env_path(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn protected_folders() -> Vec<String> {
    let mut v: Vec<String> = ["SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData", "USERPROFILE", "PUBLIC"]
        .iter()
        .filter_map(|n| env_path(n))
        .collect();
    let mut homes: Vec<String> = Vec::new();
    homes.extend(env_path("USERPROFILE"));
    homes.extend(env_path("OneDrive"));
    homes.extend(env_path("OneDriveConsumer"));
    for h in homes {
        for sub in ["Desktop", "Documents", "Downloads"] {
            v.push(format!("{h}\\{sub}"));
        }
    }
    v
}

pub(crate) fn folder_problem(root: &Path) -> Option<String> {
    let s = root.display().to_string();
    if s.contains(['"', '%', '^', '&', '!']) {
        return Some("its path contains special characters (\" % ^ & !)".into());
    }
    safety::unsafe_reason(&s, &protected_folders(), &|m| root.join(m).exists())
}

fn run_powershell_script(body: &str, root: &Path) {
    let file = std::env::temp_dir().join(format!("nf-cleanup-{}.ps1", std::process::id()));
    if fs::write(&file, body).is_err() {
        ui::skip("cannot write a temporary script, Defender exclusions not checked");
        return;
    }
    let _ = Command::new(crate::util::system_tool("powershell"))
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(&file)
        .env("NF_ROOT", root)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .status();
    let _ = fs::remove_file(file);
}

fn uninstall_warp() -> i32 {
    crate::warp::kill_app();
    let Some(e) = sys::find_uninstall_entry(&["Cloudflare WARP", "Cloudflare One Client"]) else {
        ui::skip("Cloudflare WARP is not installed");
        return 3;
    };
    println!("  Uninstalling: {} {}", e.name, e.version);
    let Some(guid) = extract_guid(&e.uninstall) else {
        ui::warn("Non-MSI uninstaller - remove Cloudflare WARP from Windows Settings > Apps");
        return 4;
    };
    match Command::new(crate::util::system_tool("msiexec")).args(["/x", guid, "/qn", "/norestart"]).status().ok().and_then(|s| s.code()) {
        Some(0) => 0,
        Some(3010) | Some(1641) => 10,
        Some(c) => {
            ui::warn(&format!("msiexec returned code {c}"));
            1
        }
        None => 1,
    }
}

/// Deletes `root` from a detached process after this one has exited (the exe lives inside it).
fn schedule_folder_removal(root: &Path) -> bool {
    let p = root.display().to_string();
    let script = format!(
        "ping -n 5 127.0.0.1 >nul & for /l %i in (1,1,10) do @(if exist \"{p}\" (rd /s /q \"{p}\" 2>nul & ping -n 4 127.0.0.1 >nul))"
    );
    Command::new(crate::util::system_tool("cmd"))
        .raw_arg(format!("/d /s /c \"{script}\""))
        .current_dir(std::env::temp_dir())
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .is_ok()
}

pub fn run(layout: &Layout) -> Result<(), String> {
    let root = layout.root.clone();
    let tr = ui::tr;
    println!("================================================================");
    println!("  {}", tr("ПОЛНОЕ УДАЛЕНИЕ NetFreedom", "FULL UNINSTALL of NetFreedom"));
    println!("================================================================\n");
    println!("{}", tr("Будет сделано:", "This will:"));
    println!("  - {}", tr("отключён Cloudflare WARP и закрыто его окно", "disconnect Cloudflare WARP and close its window"));
    println!("  - {}", tr("убран автозапуск (задача входа) и остановлен движок", "remove the autostart task and stop the engine"));
    println!("  - {}", tr("удалены служба драйвера WinDivert и её ключи реестра", "remove the WinDivert driver service and its registry key"));
    println!("  - {}", tr("возвращён DNS системы и убраны исключения Defender для этой папки", "restore the system's DNS and remove the Defender exclusions for this folder"));
    println!("  - {}\n", tr("по желанию: возвращены TCP timestamps, удалён сам Cloudflare WARP", "if you wish: restore TCP timestamps, uninstall Cloudflare WARP itself"));
    println!("{}: {}\n", tr("Папка", "Folder"), root.display());
    println!("  1. {}", tr("Очистить систему, папку оставить", "Clean the system, keep this folder"));
    println!("  2. {}", tr("Очистить систему И удалить эту папку", "Clean the system AND delete this folder"));
    println!("  3. {}", tr("Отмена", "Cancel"));
    let cancelled = || println!("\n{}", tr("Отменено. Ничего не изменено.", "Cancelled. Nothing was changed."));
    let mut del_folder = match ui::choice(tr("Выбор 1-3: ", "Select 1-3: "), "123") {
        '3' => {
            cancelled();
            return Ok(());
        }
        '2' => true,
        _ => false,
    };
    if del_folder {
        if let Some(reason) = folder_problem(&root) {
            ui::warn(&format!("{}: {reason}", tr("Папка НЕ будет удалена автоматически", "The folder will NOT be deleted automatically")));
            println!("{}", tr("Продолжаю только с очисткой системы.", "Continuing with system cleanup only."));
            del_folder = false;
        }
    }

    println!();
    let rm_warp = ui::yes_no(tr("Удалить ещё и сам Cloudflare WARP?", "Also UNINSTALL Cloudflare WARP itself?"));
    println!("\n{}", tr("NetFreedom включает TCP timestamps (их требует приём `ts`). В Windows по умолчанию они выключены.", "NetFreedom turns TCP timestamps on (the `ts` fooling needs them). The Windows default is off."));
    let revert_ts = ui::yes_no(tr("Вернуть TCP timestamps к значению Windows по умолчанию?", "Set TCP timestamps back to the Windows default?"));

    println!();
    if del_folder {
        println!("{}", tr("Папка выше и всё внутри неё будут УДАЛЕНЫ БЕЗ ВОЗВРАТА.", "The folder above and everything inside it will be PERMANENTLY deleted."));
        print!("{}", tr("Введите DELETE для подтверждения: ", "Type DELETE to confirm: "));
        if !ui::read_line().eq_ignore_ascii_case("DELETE") {
            cancelled();
            return Ok(());
        }
    } else if !ui::yes_no(tr("Начать очистку?", "Start cleanup?")) {
        cancelled();
        return Ok(());
    }

    println!("\n[1/6] {}", tr("Cloudflare WARP", "Cloudflare WARP"));
    match Warp::locate() {
        Some(w) => {
            w.disconnect();
            ui::ok(tr("команда отключения отправлена", "disconnect command sent"));
        }
        None => ui::skip(tr("warp-cli не найден", "warp-cli not found")),
    }
    crate::warp::kill_app();

    println!("[2/6] {}", tr("Автозапуск, движок и драйвер WinDivert", "Autostart, engine and the WinDivert driver"));
    if crate::maint::autostart_installed() {
        crate::maint::disable_autostart();
        ui::ok(tr("задача автозапуска удалена", "autostart task removed"));
    } else {
        ui::skip(tr("автозапуск не был включён", "autostart was not enabled"));
    }
    for (name, r) in windivert::remove_services() {
        match r {
            Removal::Removed => ui::ok(&format!("{name} {}", tr("удалена", "removed"))),
            Removal::NotInstalled => ui::skip(&format!("{name} {}", tr("не зарегистрирована", "is not registered"))),
            Removal::Failed(e) => ui::warn(&format!("{name}: {} {e}", tr("ошибка", "error"))),
        }
    }
    for name in windivert::SERVICES {
        match sys::delete_service_key(name) {
            KeyDelete::Absent => {}
            KeyDelete::Deleted => ui::ok(&format!("{name}: {}", tr("ключ реестра удалён", "registry key deleted"))),
            KeyDelete::Failed(_) => ui::warn(&format!("{name}: {}", tr("ключ занят до перезагрузки", "the key is locked until restart"))),
        }
    }

    println!("[3/6] {}", tr("DNS", "DNS"));
    match crate::dns::restore(layout) {
        Ok(true) => ui::ok(tr("DNS возвращён к настройкам до NetFreedom", "DNS restored to the settings from before NetFreedom")),
        Ok(false) => ui::skip(tr("NetFreedom DNS не менял", "NetFreedom had not changed DNS")),
        Err(e) => ui::warn(&format!("DNS: {e}")),
    }

    println!("[4/6] {}", tr("Исключения Defender", "Defender exclusions"));
    run_powershell_script(DEFENDER_PS, &root);

    println!("[5/6] {}", tr("TCP timestamps", "TCP timestamps"));
    if revert_ts {
        if windivert::disable_tcp_timestamps() {
            ui::ok(tr("TCP timestamps возвращены к значению Windows", "TCP timestamps set to the Windows default"));
        } else {
            ui::warn(tr("не удалось изменить TCP timestamps", "could not change TCP timestamps"));
        }
    } else {
        ui::skip(tr("пропущено по вашему выбору", "skipped by choice"));
    }

    println!("[6/6] {}", tr("Удаление Cloudflare WARP", "Cloudflare WARP uninstall"));
    if rm_warp {
        match uninstall_warp() {
            0 => ui::ok(tr("Cloudflare WARP удалён", "Cloudflare WARP uninstalled")),
            10 => ui::ok(tr("Cloudflare WARP удалён, перезагрузите Windows для завершения", "Cloudflare WARP uninstalled, restart Windows to finish")),
            _ => {}
        }
    } else {
        ui::skip(tr("пропущено по вашему выбору, WARP остаётся", "skipped by choice, WARP stays installed"));
    }

    println!("\n---------------- {} ----------------", tr("Проверка", "Verification"));
    let mut problems = 0;
    for name in windivert::SERVICES {
        if sys::service_state(name) != sys::SvcState::NotInstalled {
            ui::warn(&format!("{} {name} {}", tr("служба", "service"), tr("всё ещё зарегистрирована", "is still registered")));
            problems += 1;
        }
    }
    if crate::maint::autostart_installed() {
        ui::warn(tr("задача автозапуска всё ещё есть", "the autostart task is still there"));
        problems += 1;
    }
    if crate::dns::is_applied() {
        ui::warn(tr("DNS NetFreedom всё ещё применён", "NetFreedom's DNS is still applied"));
        problems += 1;
    }
    if problems == 0 {
        ui::ok(tr("следов NetFreedom в системе не осталось", "no trace of NetFreedom is left in the system"));
    } else {
        println!("  {}", tr("Перезагрузите Windows, чтобы закончить удаление перечисленного.", "Restart Windows to finish removing the items above."));
    }

    if del_folder {
        println!();
        if schedule_folder_removal(&root) {
            println!("  {}", tr("Папка будет удалена через несколько секунд после закрытия этого окна.", "The folder will be removed a few seconds after this window closes."));
        } else {
            println!("  {}: {}", tr("Удалите папку вручную", "Delete the folder manually"), root.display());
            return Err("could not schedule folder removal".into());
        }
    } else {
        println!("\n{}", tr("Очистка завершена. Папку можно удалить вручную.", "Cleanup finished. You can delete this folder manually."));
    }
    Ok(())
}
