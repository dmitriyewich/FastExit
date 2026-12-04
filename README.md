# FastExit

Плагин **FastExit.asi** ускоряет выход из **GTA San Andreas 1.0 US** в одиночной игре и в **SA:MP**.

## Установка

1. Скачайте `FastExit.asi` из раздела **Assets** на странице [последнего релиза](https://github.com/dmitriyewich/FastExit/releases/latest). Сборка из текущего `main` доступна в [GitHub Actions](#github-actions).
2. Установите ASI Loader, если он ещё отсутствует. Положите одну копию `FastExit.asi` рядом с `gta_sa.exe` или в папку, которую обрабатывает ваш ASI Loader, например `scripts` или `modloader\asi`.

Быстрый выход включается при загрузке ASI. При обновлении замените старый `FastExit.asi`. Прежний `FastExit.ini` можно удалить.

## Выход из игры

FastExit завершает процесс через `TerminateProcess` при следующих действиях.

- Подтверждение выхода из меню GTA.
- Команда `/q` или `/quit` в SA:MP.
- Alt+F4 или крестик главного окна.

Принудительное завершение пропускает сохранение настроек при выходе и запрос сетевого отключения SA:MP. Подтверждение выхода в меню GTA сохраняется.

## Совместимость

Для GTA 1.0 US плагин распознаёт сигнатуры Hoodlum и compact. Для перехвата меню дополнительно проверяются исходные инструкции в месте вызова и в `DrawQuitGameScreen`.

Версия `samp.dll` определяется по RVA точки входа (`AddressOfEntryPoint`). Плагин проверяет инструкции и перехватывает общий переход для `/q` и `/quit`, в том числе при установленном SAMPFUNCS. В последнем столбце указана соответствующая сборка из проверенного набора SAMPFUNCS 5.7.1 rel.25.

| Версия SA:MP | Совпадающая точка входа | SAMPFUNCS 5.7.1 rel.25 |
| --- | --- | --- |
| R1 | | для R1 |
| R2 | | |
| R3 | | |
| R3-1 | | для R3-1 |
| R4 | | |
| R4-2 | | |
| R5-1 | R5-2 | для R5 |
| DL-R1 | DL-R1-2 | для DL |

При несовпадении версии или инструкций соответствующий сценарий выхода остаётся штатным. В проверенной копии Arizona точки перехвата совпадают с R3-1. Команды выхода на этой сборке проверены на стенде.

## Сборка

Откройте командную строку разработчика Visual Studio 2026 с MSVC `v145` и Windows SDK `10.0.26100.0`. Соберите `Release|Win32`.

```powershell
msbuild FastExit.sln /p:Configuration=Release /p:Platform=Win32
```

`Release|Win32` собирается без CRT. Готовый плагин находится в `build\Release\Win32\FastExit.asi`.

## GitHub Actions

При push с изменениями сборки в `main` или ручном запуске без параметров workflow собирает `Release|Win32` с MSVC `v143`. Файл `FastExit.asi` доступен в **Artifacts** запуска под именем `FastExit-Release-Win32`.

При публикации релиза workflow собирает исходники из его тега и добавляет тот же файл в **Assets**. Для уже опубликованного релиза запустите [Build FastExit Release Win32](https://github.com/dmitriyewich/FastExit/actions/workflows/build-release-win32.yml) через **Run workflow** на ветке `main` и укажите `release_tag`. Если `FastExit.asi` уже загружен, повторный запуск оставит исходный файл в **Assets**.

[Исходники на GitHub](https://github.com/dmitriyewich/FastExit)
