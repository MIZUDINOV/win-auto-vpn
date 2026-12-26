# Изолированный стенд с фейковым WireGuard

Две виртуальные машины Hyper-V в закрытой сети `VpnLab`. Интернета в ней нет, адаптер на основном компьютере не создаётся.

| ВМ | Адреса | Что делает |
|---|---|---|
| `VpnLab-Windows` | `10.99.0.2`, в VPN `10.8.0.2` | Служба VPN и фейковая игра |
| `VpnLab-Server` | `10.99.0.1`, в VPN `10.8.0.1` | Настоящий WireGuard с тестовыми ключами, DNS и фейковый интернет `203.0.113.10` |

Сервер отвечает адресом, который видит: `10.8.0.2` означает «через VPN», `10.99.0.2` означает «напрямую». Он же записывает всё, что приходит мимо WireGuard.

## Файлы

- `crates/lab`: `lab-game.exe` (фейковая игра) и `lab-ctl.exe` (управляет службой через тот же канал, что и интерфейс).
- `lab/server`: сервер. `lab/make-server.py` и `lab/make-iso.ps1` собирают его образ и создают ключи.
- `lab/create-vms.ps1`: создаёт обе ВМ и закрытый коммутатор.
- `lab/windows/run.ps1`: все проверки внутри Windows. На компьютере, который не является виртуальной машиной, не запускается.

Готовый набор собирается в отдельной папке и в репозиторий не входит. В примерах это `D:\VpnLab`, подставьте свою. `create-vms.ps1` должен лежать в ней же.

## Подготовка

1. Скачать ISO Windows 11 x64: [пробная Enterprise](https://www.microsoft.com/evalcenter/evaluate-windows-11-enterprise) или обычная Pro.
2. В PowerShell **от администратора** на основном компьютере:

   ```powershell
   powershell -ExecutionPolicy Bypass -File D:\VpnLab\create-vms.ps1 -WindowsIso 'D:\путь\к\windows.iso'
   ```

3. Открыть «Диспетчер Hyper-V», запустить `VpnLab-Windows` и сразу нажать любую клавишу для загрузки с диска. Установить Windows с **локальной** учётной записью администратора и паролем, который нигде больше не используется.
4. Переключить ВМ с интернета на закрытую сеть:

   ```powershell
   Connect-VMNetworkAdapter -VMName VpnLab-Windows -SwitchName VpnLab
   ```

5. Сохранить доступ к ВМ. Пароль вводится в окне Windows и шифруется для вашей учётной записи:

   ```powershell
   Get-Credential | Export-Clixml D:\VpnLab\vm-credential.xml
   ```

## Запуск вручную

Запустить `VpnLab-Server`, в его окне дождаться `lab server is ready`. Скопировать `D:\VpnLab\windows` в `C:\VpnLab` внутри ВМ, затем там от администратора:

```powershell
powershell -ExecutionPolicy Bypass -File C:\VpnLab\run.ps1 -Setup
```

```powershell
powershell -ExecutionPolicy Bypass -File C:\VpnLab\run.ps1
```

```powershell
powershell -ExecutionPolicy Bypass -File C:\VpnLab\run.ps1 -Mode v6
```

Результаты: `results-v4.csv`, `results-v6.csv`, журналы рядом.

## Удаление

Выключить и удалить обе ВМ в «Диспетчере Hyper-V», затем коммутатор `VpnLab` и папку `D:\VpnLab`.

## Чего стенд не покажет

Античиты, настоящие игры, реальный пинг, Wi-Fi, домашний роутер и настоящий интернет.
