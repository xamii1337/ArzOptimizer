# ArzOptimizer

Нативный `.asi`-оптимизатор CPU-потока для клиента **Arizona RP (GTA San Andreas / SA-MP)** без какого-либо ухудшения графики и модификации файлов игры на диске.

> *Native x86 `.asi` runtime CPU optimizer for Arizona RP (GTA:SA / SA-MP) — no graphics downgrades, no disk patches, automatic SSE2 / AVX2+FMA3+BMI1 dispatch.*

---

## Что оптимизирует (только в RAM)

1. **Устраняет MinGW SJLJ + `winpthreads` spinlock в `vorbisFile.dll` и `crashlog.dll`**
   - Обе библиотеки собраны 32-битным MinGW с SJLJ-исключениями и `posix`-потоками, из-за чего каждый вызов C++-функций с деструкторами уходит в `pthread_spin_lock` и `TlsGetValue` / `GetLastError`.
   - Плагин генерирует 30–45-байтные x86 JIT-стабы с прямым lock-free доступом к TEB TLS (`fs:[0x0E10 + slot*4]`) и безопасной однократной миграцией каждого потока (полностью сохраняя семантику C++ исключений).
2. **Точный lock-free кэш Uniscribe (`USP10`) для шрифтов `d3dx9_25.dll` / `d3dx9_43.dll`**
   - Кэширует результаты `ScriptItemize`, `ScriptBreak`, `ScriptShape` и `ScriptPlace` на рендер-потоке (инвалидация по `ScriptFreeCache`), снимая повторный GDI/`TextShaping.dll` shaping одних и тех же ников, 3D-текстов и чата.
3. **Самопроверяющийся `O(1)` кэш + SIMD-скан пула объектов `samp.dll`**
   - Ускоряет линейный поиск `CEntity* -> SampObject/ID` в `samp.dll`, проверяя валидность слота при каждом попадании (`entries[id]->m_pGameEntity == ptr`).
4. **Облегчённый кэш D3D9-состояний и фильтр `QueryInterface`**
   - Отбрасывает дублирующиеся `SetRenderState`, `SetTexture`, `SetSamplerState` (с корректной инвалидацией на `StateBlock::Apply`, `Reset`, `Present`) и блокирует частые холостые вызовы `QueryInterface({3a7f2b1c-...})` (актуально в том числе при игре через DXVK, где это вызывало спам в лог).
5. **SIMD-математика RenderWare 3.6 + GTA SA (`RwMatrixMultiply`, `RwV3dTransform*`, `CQuaternion::Slerp`)**
   - При запуске проверяет `CPUID` + `XGETBV`: на современных процессорах с **AVX2 + FMA3 + BMI1** включает быстрый путь, на более старых x86 CPU безопасно использует **SSE2**.

---

## Замеры на практике

Стенд: Intel Core i5-9500F + AMD Radeon RX 590, Центральный рынок (ровно 119 сущностей в кадре, графика без изменений):

| Метрика | До | После (с DXVK + конфигами) |
|---|---:|---:|
| **Средний FPS на ЦР** | 52.0 FPS | **121.6 FPS** |
| **1% Low FPS на ЦР** | 17.6 FPS | **108.6 FPS** |
| **p99 времени кадра** | 56.96 ms | **9.21 ms** |
| Пустой интерьер | — | до 350 FPS |

---

## Совместимость и безопасность

- **Процессор:** любой x86/x64 Windows CPU с поддержкой **SSE2** (практически все процессоры с ~2003 года). `AVX2/FMA3/BMI1` активируются автоматически только после проверки `CPUID` + `OSXSAVE`.
- **Обновления лаунчера:** перед установкой каждого перехвата в памяти проверяются точные байтовые сигнатуры (prologue / IAT / data table). При несовпадении после обновления клиента конкретный модуль просто пропускается без краша.
- **Файлы на диске:** ничего не патчит на диске; плагин можно удалить в любой момент.

---

## Установка

1. Скачай готовый `_ArzOptimizer.asi` из **Releases** (или собери сам по инструкции ниже).
2. Положи файл `_ArzOptimizer.asi` в папку игры рядом с `gta_sa.exe` (обычно `...\Arizona Games Launcher\bin\arizona\`).
3. *(Опционально, для видеокарт с поддержкой Vulkan, особенно AMD)*: можно дополнительно использовать [DXVK](https://github.com/doitsujin/dxvk/releases) (32-битный `d3d9.dll` из ветки `1.10.3` + `dxvk.conf` с `d3dx9` / `DXVK_LOG_LEVEL=none`).

---

## Сборка из исходников

Требуется только **Zig** (`0.14+`) — без необходимости ставить Visual Studio:

```bat
build.bat
```

Или напрямую:

```bash
zig c++ -target x86-windows-gnu -shared -O3 -march=pentium4 -msse2 -fno-exceptions -fno-rtti -s \
  -o build/_ArzOptimizer.asi src/optimizer.cpp -lkernel32
```

Готовый файл появится в `build/_ArzOptimizer.asi`. Также в репозитории настроен GitHub Actions (`.github/workflows/build.yml`).
