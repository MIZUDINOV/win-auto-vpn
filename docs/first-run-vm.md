# Первый запуск в виртуальной машине

Сценарий целиком ещё не выполнялся. Ожидаемые результаты выведены из кода, поэтому расхождение может означать ошибку и в программе, и в сценарии.

**Правила**

- Все шаги, кроме сборки и снимков, выполняются только внутри ВМ. На основной машине `vpn-service.exe` не запускать.
- Не прошёл шаг с пометкой **СТОП**: дальше не идти, сохранить журнал, откатить снимок.
- Игры здесь не проверяем: античиты часто не работают в ВМ. Вместо игры используем копию `curl.exe`.

## 1. Что подготовить

- ВМ с Windows 11 x64. Примеры ниже для Hyper-V.
- Подключение к ВМ через окно Hyper-V, **не через RDP по сети**: kill-switch закрывает локальную сеть и оборвёт сеанс.
- Файл `.conf` WireGuard с **отдельным ключом (peer) для ВМ**. Один ключ на двух работающих устройствах ломает связь на обоих.
- Требования к `.conf`: один `[Peer]`, `AllowedIPs = 0.0.0.0/0`, IPv4 в `Address`, IPv4 в `DNS`.
- Если на основной машине включён VPN, трафик ВМ при NAT тоже пойдёт через него. Тогда сервер в `.conf` должен быть другим, иначе «напрямую» и «через VPN» покажут один адрес.

## 2. Сборка на основной машине

Обычная сборка требует в ВМ пакет Visual C++ Redistributable. Этот скрипт встраивает нужные библиотеки в exe:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build-release.ps1
```

Понадобятся `vpn-service.exe` и `vpn-ui.exe` из `target\x86_64-pc-windows-msvc\release` и папка `scripts\vm`.

## 3. Чистый снимок

Выключите ВМ и в консоли администратора **на основной машине** выполните (имя ВМ своё):

```powershell
Checkpoint-VM -Name 'VpnTest' -SnapshotName 'clean'
```

Это точка отката для всего сценария.

## 4. Файлы и wintun

Дальше всё внутри ВМ, в PowerShell от администратора.

1. Создайте папки:

   ```powershell
   New-Item -ItemType Directory -Force 'C:\Program Files\VPN','C:\VpnTest\direct'
   ```

2. Скопируйте оба exe в `C:\Program Files\VPN`, скрипты и `.conf` в `C:\VpnTest`.
3. Скачайте архив с <https://www.wintun.net>, сверьте его SHA-256 с указанным на сайте (`Get-FileHash`). Из папки `wintun\bin\amd64` положите `wintun.dll` в `C:\Program Files\VPN`.
4. Проверьте подпись. **СТОП**, если статус не `Valid` или подписал не WireGuard LLC:

   ```powershell
   Get-AuthenticodeSignature 'C:\Program Files\VPN\wintun.dll' | Format-List Status,SignerCertificate
   ```

5. Подготовьте программы, которые изображают игру:

   ```powershell
   Copy-Item C:\Windows\System32\curl.exe C:\VpnTest\direct\curl.exe
   ```

   ```powershell
   Copy-Item C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe C:\VpnTest\direct\udpcheck.exe
   ```

   Имя `udpcheck.exe` важно: `powershell.exe` программа намеренно никогда не пускает напрямую.

## 5. Состояние до запуска

Команды проверки обращаются к серверам Cloudflare и Google. Адрес берётся по IP, поэтому результат не зависит от DNS.

```powershell
powershell -ExecutionPolicy Bypass -File C:\VpnTest\state.ps1 -Out C:\VpnTest\before.txt
```

```powershell
C:\VpnTest\direct\curl.exe -s -m 10 https://1.1.1.1/cdn-cgi/trace | Select-String '^ip='
```

```powershell
C:\VpnTest\direct\udpcheck.exe -ExecutionPolicy Bypass -File C:\VpnTest\stun.ps1
```

Запишите оба адреса: это **обычный IP**. Для UDP отметьте ещё, одинаков ли порт у двух серверов.

## 6. Запуск службы

Окно 1, от администратора. Цвета отключены, чтобы журнал читался:

```powershell
$env:NO_COLOR = '1'
```

```powershell
cmd /c '"C:\Program Files\VPN\vpn-service.exe" --allow-network-changes > C:\VpnTest\service.log 2>&1'
```

Окно остаётся занятым, это нормально. Окно 2, журнал:

```powershell
Get-Content C:\VpnTest\service.log -Wait
```

Запустите `C:\Program Files\VPN\vpn-ui.exe` обычным двойным щелчком. Окно умеет запускать службу само, но здесь она уже работает в окне 1, чтобы журнал был на виду: запроса прав быть не должно.

| Проверка | Ожидается |
|---|---|
| Интерфейс | «VPN выключен», а не «Служба не запущена» |
| Кнопка без профиля | «Включён без туннеля», интернет работает; повторное нажатие выключает |
| Интернет в ВМ | Работает как раньше: до подключения сеть не меняется |

## 7. Профиль и подключение

1. Нажмите «Импортировать .conf», выберите файл. В настройках появятся имя и адрес сервера.
2. На вкладке «Игры» нажмите «Добавить exe» и добавьте `C:\VpnTest\direct\curl.exe`, затем `C:\VpnTest\direct\udpcheck.exe`.
3. На главном экране нажмите кнопку подключения.

Ожидается «Защищено» в пределах примерно 30 секунд. **СТОП** при ошибке: её текст будет на экране, подробности в журнале. После ошибки интернет должен вернуться сам.

## 8. Проверки

Обычный `curl.exe` должен идти через VPN, копия из `C:\VpnTest\direct` напрямую.

### 8.1. Разделение трафика

| № | Команда | Ожидается |
|---|---|---|
| 1 | `C:\Windows\System32\curl.exe -s -m 10 https://1.1.1.1/cdn-cgi/trace` | `ip=` адрес VPN-сервера. **СТОП**, если обычный IP |
| 2 | `C:\VpnTest\direct\curl.exe -s -m 10 https://1.1.1.1/cdn-cgi/trace` | `ip=` обычный IP |
| 3 | `powershell -ExecutionPolicy Bypass -File C:\VpnTest\stun.ps1` | Адрес VPN-сервера. **СТОП**, если обычный IP |
| 4 | `C:\VpnTest\direct\udpcheck.exe -ExecutionPolicy Bypass -File C:\VpnTest\stun.ps1` | Обычный IP. Порты у двух серверов совпадают или различаются так же, как в шаге 5 |
| 5 | `Resolve-DnsName example.com` | Имя находится |
| 6 | `C:\VpnTest\direct\curl.exe -m 10 http://1.1.1.1:81` | Отказ или таймаут, зависания нет |

### 8.2. Утечки

Узнайте IP физического адаптера (не «VPN Tunnel»):

```powershell
Get-NetIPAddress -AddressFamily IPv4 | Format-Table InterfaceAlias,IPAddress
```

| № | Команда | Ожидается |
|---|---|---|
| 7 | `C:\Windows\System32\curl.exe -s -m 10 --interface <IP адаптера> https://1.1.1.1/cdn-cgi/trace` | Ошибка соединения. **СТОП**, если ответ пришёл |
| 8 | `C:\Windows\System32\curl.exe -s -m 10 -g "https://[2606:4700:4700::1111]/cdn-cgi/trace"` | IPv6 есть в профиле: адрес VPN. Нет: ошибка. **СТОП**, если ваш обычный IPv6 |

Затем посмотрите, что реально уходит через физический адаптер. Найдите его Id командой `pktmon list` и подставьте вместо `<Id>`:

```powershell
pktmon start --capture --comp <Id> --pkt-size 128 --file-name C:\VpnTest\leak.etl
```

Около минуты открывайте сайты и выполните команды 1 и 3. **Не запускайте** программы из `direct`: их трафик здесь законный и помешает. Потом:

```powershell
pktmon stop
```

```powershell
pktmon etl2txt C:\VpnTest\leak.etl --out C:\VpnTest\leak.txt
```

В файле допустимы только UDP с сервером из `.conf`, ARP, DHCP и служебный ICMPv6. **СТОП**, если есть порт 53 или другие внешние адреса.

### 8.3. Потеря сервера

Подставьте IP сервера из `.conf`:

```powershell
New-NetFirewallRule -DisplayName 'VpnTest block server' -Direction Outbound -Protocol UDP -RemoteAddress <IP сервера> -Action Block
```

- Откройте несколько сайтов и подождите до минуты: ожидается «Восстанавливаем связь…».
- Команда 1 не отвечает. **СТОП**, если она вернула обычный IP.
- Команда 2 по-прежнему возвращает обычный IP.

Снимите блокировку. Связь должна восстановиться сама:

```powershell
Remove-NetFirewallRule -DisplayName 'VpnTest block server'
```

### 8.4. Смена сети

На основной машине отключите сетевой адаптер ВМ и через 10 секунд подключите снова (имя коммутатора своё, список даёт `Get-VMSwitch`):

```powershell
Disconnect-VMNetworkAdapter -VMName 'VpnTest'
```

```powershell
Connect-VMNetworkAdapter -VMName 'VpnTest' -SwitchName 'Default Switch'
```

Ожидается «Восстанавливаем связь…», затем «Защищено». Повторите команды 1 и 2.

### 8.5. Включение при запущенной «игре»

Отключите VPN, запустите `udpcheck.exe` из шага 8.6 с `-Count 60` и нажмите кнопку подключения. Ожидается предупреждение «Игра из исключений запущена», по «Отмена» ничего не меняется.

### 8.6. Отключение во время «игры»

1. Запустите долгую проверку:

   ```powershell
   C:\VpnTest\direct\udpcheck.exe -ExecutionPolicy Bypass -File C:\VpnTest\stun.ps1 -Count 120
   ```

2. Через 10 секунд отключите VPN и выберите «Отключить после выхода из игры».
3. Адрес **и порт** в выводе не должны измениться: для игры это и есть сохранённое соединение.
4. Команда 1 теперь возвращает обычный IP.
5. После завершения проверки в интерфейсе за несколько секунд появится «Не подключено», адаптер «VPN Tunnel» исчезнет.

## 9. Штатное выключение

Подключитесь снова, затем нажмите Ctrl+C в окне 1 и дождитесь завершения.

```powershell
powershell -ExecutionPolicy Bypass -File C:\VpnTest\state.ps1 -Out C:\VpnTest\after.txt
```

```powershell
Compare-Object (Get-Content C:\VpnTest\before.txt) (Get-Content C:\VpnTest\after.txt)
```

Ожидается пустой вывод и рабочий интернет. Различия допустимы только из-за смены адреса самой ВМ, например после шага 8.4. Строк с «VPN Tunnel», правил брандмауэра `VPN Service: *` и фильтров `VPN kill switch` быть не должно.

## 10. Аварийное завершение

Запустите службу заново, подключитесь и завершите её принудительно:

```powershell
Stop-Process -Name vpn-service -Force
```

Снова снимите состояние в `C:\VpnTest\crash.txt` и сравните с `before.txt`.

- Интернет работает уже **без VPN**: это известное ограничение прототипа.
- Адаптера и фильтров нет.
- Правила брандмауэра `VPN Service: direct TCP` и `VPN Service: direct UDP` могут остаться.
- Повторный запуск службы и подключение работают.

## 11. Откат

**Основной способ:** вернуть снимок на основной машине. Он удалит из ВМ всё, включая `.conf` и журналы, поэтому сначала скопируйте нужное.

```powershell
Restore-VMSnapshot -VMName 'VpnTest' -Name 'clean'
```

**Без отката снимка**, если пропал интернет, внутри ВМ от администратора:

1. Завершите службу. Вместе с ней должны исчезнуть фильтры и адаптер:

   ```powershell
   Stop-Process -Name vpn-service,vpn-ui -Force -ErrorAction SilentlyContinue
   ```

2. Удалите правила брандмауэра:

   ```powershell
   Remove-NetFirewallRule -DisplayName 'VPN Service: *' -ErrorAction SilentlyContinue
   ```

3. Остановите сеанс событий о процессах:

   ```powershell
   logman stop VpnServiceProcessTrace -ets
   ```

4. Если сеть не вернулась, перезагрузите ВМ. Не помогло и это: верните снимок и запишите, что было до сбоя.

Настройки и зашифрованный профиль лежат в `C:\ProgramData\VpnService`. После испытаний удалите на сервере ключ, выданный для ВМ.

## 12. Итог

Сохраните `service.log`, `before.txt`, `after.txt`, `crash.txt` и `leak.txt`. Приватного ключа в журнале быть не должно, но адреса серверов и пути к программам там есть.

| Раздел | Прошёл | Заметки |
|---|---|---|
| 6. Служба и интерфейс | | |
| 7. Подключение | | |
| 8.1. Разделение трафика | | |
| 8.2. Утечки | | |
| 8.3. Потеря сервера | | |
| 8.4. Смена сети | | |
| 8.5. Включение при запущенной «игре» | | |
| 8.6. Отключение во время «игры» | | |
| 9. Штатное выключение | | |
| 10. Аварийное завершение | | |

К играм на основной машине переходим, только если пройдено всё.
