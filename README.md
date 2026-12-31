# TotK Remastered (Nintendo Switch — v1.4.3 / v1.0.0)

> **Clean-room ExeFS patcher, `subsdk1` engine plugin & optional local RomFS/Maxwell shader patcher** for *The Legend of Zelda: Tears of the Kingdom* (`v1.4.3`, TitleID `0100F2C0115B6000`, BuildID `277178B7DBA1B6D4949A84778D4ABC58B31B34F5`) on Nintendo Switch (Atmosphère).
> Works identically for **both installed digital copies (eShop / NSP)** and **physical gamecards (cartridge + official v1.4.3 update)** across all regions.

---

## Возможности (v3.0.0)

- **Нативное внутриигровое меню графики в Настройках игры (`Система → Параметры`, 3 пресета):**
  - Переключаются на лету без перезапуска и автоматически сохраняются в сейв (`save:/totk_remaster.cfg` с CRC32):
    1. **Performance (Производительность)** — синхронный динамический `30 ↔ 60 FPS` (19.2 МГц точный `dTicks`, замок 30.000 Гц на катсценах/EventFlow, фикс чёрного фона колеса способностей), сниженная нагрузка для максимальной плавности.
    2. **Balance (Баланс)** *(по умолчанию)* — чёткая картинка без мыла FSR1, Switch-Reflex минимальная задержка, 8× AF, GOB-выровненные солнечные тени, защита от провалов до 20 FPS, комфортный стоковый бюджет.
    3. **Quality (Качество)** — нативные `1280×720` (портатив) / `1920×1080` (док), 16× AF + чёткий LOD террейна, без замыливания FSR1/DoF, улучшенные тени и сглаживание.
- **Switch-Reflex + Triple Buffering (`swp=3`):** минимальная задержка ввода (`NVNsync` QD=1) и фикс бага чёрного фона колеса способностей (`ui_anim_step_clamp`).
- **100% Clean-Room архитектура:**
  - Ни репозиторий, ни релизы **не содержат** ни одного файла/ассета/шейдера/бинарника Nintendo!
  - Готовый ExeFS-релиз содержит только наш чистый C++/ARM64 плагин `subsdk1` (33 КБ) и бинарный IPS32-патч (1.3 КБ) — этого достаточно для полноценной работы мода!
  - Дополнительно в репозитории есть **локальный RomFS & Maxwell-шейдер патчер** (`totk_patcher.py romfs`), который умеет хирургически патчить (с 0-байт дельтой, без перезаписи `ResourceSizeTable`) ваш собственный легальный дамп RomFS прямо на вашем ПК.

---

## Совместимость: Картридж и Установленная игра (Digital / eShop)

1. **Универсальный TitleID `0100F2C0115B6000`**: один и тот же TitleID для всех регионов и обоих носителей (**физический картридж** и **цифровая eShop-версия**).
2. **Картридж + официальное обновление `v1.4.3`**: Horizon OS поверх картриджа загружает `main` с тем же самым BuildID `277178B7DBA1B6D4949A84778D4ABC58B31B34F5`.
3. **Безопасный слот `subsdk1` и автопроверка версии**:
   - Используется слот `subsdk1` — родной `subsdk0` (`multimedia`) не затрагивается.
   - При запуске `subsdk1` проверяет сигнатуру `main` (`v1.4.3` / `v1.0.0`) и динамически резолвит символы `sdk` через `DT_GNU_HASH` + `DT_HASH`. При запуске неподдерживаемой версии плагин безопасно переходит в passthrough без вылетов.
4. **Примечание для владельцев картриджей на CFW (Hekate/Atmosphère)**: если сам слот картриджа отключён защитой фьюзов, проверьте `autonogc=0` в `bootloader/hekate_ipl.ini` / `atmosphere/config/BCT.ini`.

---

## Ручная установка

### Способ 1 — Быстрая установка (ExeFS релиз — 30 секунд, картридж и цифра)
ExeFS-пакет работает **полностью автономно** без RomFS и уже включает меню 3 пресетов, 720p/1080p, отключение FSR1, Switch-Reflex, Triple Buffering, Dynamic 30↔60 FPS, GOB-тени и 16× AF:

1. Скачайте архив **`TotK-Remastered-v3.0.0-Atmosphere-ExeFS.zip`** со страницы [Releases](../../releases).
2. Подключите microSD к ПК (напрямую, через **Hekate UMS**, **DBI MTP**, **FTP** или [`switch-adb`](https://github.com/b1t0nese/switch-adb)).
3. Распакуйте содержимое архива **в корень SD-карты**:
   ```text
   sdmc:/
   └── atmosphere/
       ├── contents/
       │   └── 0100F2C0115B6000/
       │       └── exefs/
       │           └── subsdk1
       └── exefs_patches/
           └── totk_switch_perf/
               └── 277178B7DBA1B6D4949A84778D4ABC58B31B34F5.ips
   ```
4. Запустите *Tears of the Kingdom* (`v1.4.3`), откройте **Система → Параметры** и выберите пресет графики.

### Способ 2 — Опциональный локальный патчер RomFS (для максимального визуала без скачивания ассетов)
Если вы хотите дополнительно применить хирургические 0-байтовые патчи к RomFS (убирание зеленоватой дымки `EnvPalette`, оптимизация SSAO `mip_blur=0`, UI-тени `256²` `-15.75 МиБ` VRAM, `ShadowPrePass` без мерцания):

1. Сдампите RomFS своей легальной копии игры (**с картриджа + обновления** или **установленной цифровой версии**) с помощью `nxdumptool` на ПК (например, в папку `./my_totk_romfs`).
2. Установите зависимости и запустите патчер:
   ```bash
   pip install zstandard pycryptodome
   python3 totk_patcher.py romfs --romfs-dir ./my_totk_romfs --game-version 1.4.3 --out ./out_sd
   ```
3. Скопируйте сгенерированную папку `./out_sd/atmosphere/contents/0100F2C0115B6000/romfs/` на вашу SD-карту.

### Удаление
Удалите `sdmc:/atmosphere/exefs_patches/totk_switch_perf/`, `sdmc:/atmosphere/contents/0100F2C0115B6000/exefs/subsdk1` (и опционально `.../romfs/`). Сохранения игры остаются нетронутыми.

---

## Сборка ExeFS из исходников (Clean-Room Patcher)

```bash
# 1. Сгенерировать чистый IPS32-патч (Python 3, файлы игры не нужны!)
python3 totk_patcher.py exefs --out ./out_sd

# (Опционально) Проверить BuildID вашего дампа main:
python3 totk_patcher.py exefs --verify-main /path/to/your_dumped_main --out ./out_sd

# 2. Собрать subsdk1 из C++/ASM исходников через devkitA64 (Docker)
docker run --rm -v "$(pwd)/subsdk_plugin:/work" -w /work devkitpro/devkita64:latest bash -lc "make clean && make -j4"
python3 totk_patcher.py exefs --out ./out_sd
```

Подробные технические отчёты и замеры на реальном железе: [docs/FINAL_LIVE_HARDWARE_AB_REPORT.md](docs/FINAL_LIVE_HARDWARE_AB_REPORT.md) и [docs/01_SWITCH_TOTK_ARCHITECTURE_AND_PATCH_ANALYSIS.md](docs/01_SWITCH_TOTK_ARCHITECTURE_AND_PATCH_ANALYSIS.md).

---

## Правовая информация (Legal Disclaimer)

Данный репозиторий является **100% clean-room** проектом с открытым исходным кодом (лицензия MIT). Он **не содержит** и **не распространяет** никаких файлов, ассетов, RomFS-архивов, шейдеров, ключей или SDK Nintendo. Для использования необходима легально приобретённая копия *The Legend of Zelda: Tears of the Kingdom* на Nintendo Switch.
