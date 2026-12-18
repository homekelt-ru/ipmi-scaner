# Установка IPMI Scanner на AlmaLinux 10

Все команды выполняются от root. Сервер должен иметь сетевой доступ к сетям, где находятся BMC
(UDP/623, а для определения модели — TCP/443).

## 1. Установка Docker

```bash
# убрать podman/runc, если стоят: они конфликтуют с пакетами Docker
dnf remove -y podman buildah runc 2>/dev/null || true

dnf install -y dnf-plugins-core git
dnf config-manager --add-repo https://download.docker.com/linux/rhel/docker-ce.repo
dnf install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

systemctl enable --now docker
docker --version && docker compose version
```

## 2. Загрузка проекта

Публичный репозиторий клонируется напрямую:

```bash
git clone https://github.com/homekelt-ru/ipmi-scaner.git /opt/ipmi-scanner
```

Для приватного репозитория нужен deploy key (доступ только на чтение к одному репозиторию):

```bash
ssh-keygen -t ed25519 -N "" -f ~/.ssh/ipmi_scanner_deploy -C "ipmi-scanner@$(hostname)"
cat ~/.ssh/ipmi_scanner_deploy.pub
# GitHub → репозиторий → Settings → Deploy keys → Add deploy key → вставить ключ

cat >> ~/.ssh/config <<'EOF'
Host github-ipmi
    HostName github.com
    User git
    IdentityFile ~/.ssh/ipmi_scanner_deploy
    IdentitiesOnly yes
EOF

git clone git@github-ipmi:homekelt-ru/ipmi-scaner.git /opt/ipmi-scanner
```

## 3. Настройка

```bash
cd /opt/ipmi-scanner
cp .env.example .env
chmod 600 .env
vi .env
```

Обязательно поменяйте:

| Параметр | Значение |
|---|---|
| `IPMI_NETWORKS` | ваши сети с BMC, например `10.10.0.0/24 10.20.0.1-100` |
| `IPMI_INTERVAL_MINUTES` | плановый скан сетей, минут (`0` — только вручную, по умолчанию) |
| `IPMI_BMC_INTERVAL_MINUTES` | автосбор данных BMC, минут (`30` по умолчанию; `0` — только по кнопке) |
| `IPMI_SWITCH_INTERVAL_MINUTES` | опрос коммутаторов, минут (`30` по умолчанию; `0` — вручную) |
| `IPMI_SENSOR_INTERVAL_MINUTES` | опрос датчиков климата SNR ERD, минут (`5` по умолчанию; `0` — вручную) |
| `IPMI_UPS_INTERVAL_MINUTES` | опрос ИБП Eaton, минут (`1` по умолчанию; `0` — вручную) |
| `IPMI_WEB_LISTEN` | `127.0.0.1` — панель только через SSH-туннель; `0.0.0.0` — открыть наружу |
| `IPMI_WEB_PASSWORD` | **обязателен**, если `IPMI_WEB_LISTEN=0.0.0.0` |

## 4. Запуск

```bash
cd /opt/ipmi-scanner
docker compose up -d --build
docker compose ps        # STATUS должен стать (healthy)
docker compose logs -f
```

Контейнер запускается в режиме `restart: unless-stopped` и сам поднимается после перезагрузки сервера.

## 5. Firewall (только если панель открыта наружу)

Контейнер использует сеть хоста, поэтому порт открывается в firewalld хоста.
Лучше разрешить доступ только с доверенных адресов:

```bash
firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="203.0.113.10/32" port port="8623" protocol="tcp" accept'
# или для всех (не рекомендуется):
# firewall-cmd --permanent --add-port=8623/tcp
firewall-cmd --reload
```

Для самого сканирования и опроса устройств по SNMP (UDP/161) ничего открывать на сервере не нужно:
ответы BMC, коммутаторов, датчиков и ИБП на исходящие запросы firewalld пропускает автоматически.

Если `IPMI_WEB_LISTEN=127.0.0.1`, панель открывается через туннель с вашего компьютера:

```bash
ssh -L 8623:127.0.0.1:8623 root@<сервер>
# затем в браузере: http://127.0.0.1:8623/
```

## 6. Коммутаторы, датчики климата и ИБП (SNMP)

Коммутаторы, датчики температуры/влажности и ИБП опрашиваются по SNMP (UDP/161) с исходящими
запросами из контейнера — на сервере порты открывать не нужно. На самих устройствах должен быть
разрешён доступ с IP сервера панели (например, `10.0.14.16`), а SNMP — включён.

- **Коммутаторы** — раздел «Коммутаторы» → «Добавить коммутатор»: IP, название, локация, версия
  SNMP (`2c` или `3`), community / SNMPv3-учётные данные.
- **Датчики климата SNR ERD-2S / ERD-2.3** — страница «Обзор» → блок «Климат» → «Добавить датчик»:
  IP, локация, community, версия SNMP (для ERD-2S обычно `1`). Показываются температура, влажность
  и напряжение.
- **ИБП Eaton 9SX / 9PX и др.** — страница «Обзор» → блок «ИБП» → «Добавить ИБП»: IP, название,
  локация, community, версия SNMP (`2c` или `1`). Показываются нагрузка в кВт и %, полная мощность,
  батарея, напряжения, частота и источник питания.

Проверка SNMP из контейнера:

```bash
# датчик SNR ERD (SNMPv1, MIB SNR-ERD-2): температура
docker exec ipmi-scanner snmpget -v1 -c public -t 2 -r 1 10.0.14.34 1.3.6.1.4.1.40418.2.2.4.1.0

# ИБП Eaton (XUPS-MIB): модель и активная нагрузка в ваттах
docker exec ipmi-scanner snmpget -v2c -c public -t 2 -r 1 10.0.10.211 1.3.6.1.4.1.534.1.1.2.0
docker exec ipmi-scanner snmpget -v2c -c public -t 2 -r 1 10.0.10.211 1.3.6.1.4.1.534.1.4.9.3.0
```

Интервалы опроса задаются в `.env`: `IPMI_SWITCH_INTERVAL_MINUTES`,
`IPMI_SENSOR_INTERVAL_MINUTES`, `IPMI_UPS_INTERVAL_MINUTES` (`0` — только вручную). Community
хранятся в SQLite и не отдаются через API.

## 7. Образы ISO (виртуальный CD/DVD)

Образы загружаются через веб-панель: блок **«Библиотека образов (ISO)» → «Загрузить образ»**.
После загрузки сервис показывает ссылку для BMC (её можно вставить в *Scripted Media URL* в iLO).
Файлы хранятся в томе Docker `ipmi_ipmi-data` (каталог `/data/images`), отдельно копировать на сервер ничего не нужно.

BMC скачивает образы с сервиса по HTTP, поэтому порт 8624 должен быть доступен **из сети BMC**
(на сервере с сервисом он открывается так):

```bash
firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="<сеть BMC, напр. 10.10.0.0/24>" port port="8624" protocol="tcp" accept'
# старые Supermicro монтируют ISO только по SMB — открываем и 445-й порт для сети BMC
firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="<сеть BMC, напр. 10.10.0.0/24>" port port="445" protocol="tcp" accept'
firewall-cmd --reload
```

### Порты туннелей до веб-интерфейса BMC

Кнопка «Открыть веб-интерфейс BMC» в панели открывает порт из диапазона 9443–9499. Разрешите его
с адреса, с которого вы работаете в панели:

```bash
firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="<ваш IP или сеть>" port port="9443-9499" protocol="tcp" accept'
firewall-cmd --reload
```

## 8. Проверка

```bash
# разовый скан из контейнера с выводом в консоль
docker compose run --rm ipmi-scanner scan 10.10.0.0/24 --redfish

# список сохранённых BMC
docker compose exec ipmi-scanner python -m ipmi_scanner list
```

## Обновление

```bash
cd /opt/ipmi-scanner
git pull
docker compose up -d --build
docker image prune -f
```

## Резервная копия базы

```bash
docker compose exec ipmi-scanner python -c \
  "import sqlite3; sqlite3.connect('/data/ipmi.db').backup(sqlite3.connect('/data/backup.db'))"
docker cp ipmi-scanner:/data/backup.db ./ipmi-backup-$(date +%F).db
```

## Возможные проблемы

- **BMC не находятся.** Проверьте с сервера `ping` до BMC и что UDP/623 не режется по пути.
  Если есть `ipmitool`, выполните `ipmitool -I lanplus -H <ip> -U x -P x chassis status`:
  ошибка аутентификации означает, что BMC доступен.
- **Порт 8623 занят.** Поменяйте `IPMI_WEB_PORT` в `.env` и выполните `docker compose up -d`.
- **SELinux и свой config.toml.** При монтировании файла добавьте суффикс `:Z`:
  `- ./config.toml:/app/config.toml:ro,Z`.
