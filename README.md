# fsrescue

[English](README.en.md)

Читання FAT12/16/32, exFAT і NTFS **лише на читання** — для порятунку даних з
носіїв, що відмовляють, і з образів, з якими щось трапилось.

- **Нечитані сектори — це дірки, а не помилки.** Битий кластер усередині файла
  повертається нулями, і `FileReader::damaged_ranges` точно каже, де саме.
  Биті кластери каталогів і записи MFT рахуються в `ScanResult`, а сканування
  йде далі.
- **Видалені файли видно і їх можна прочитати**: записи FAT з `0xE5`, набори
  записів exFAT зі знятим бітом «використовується», записи MFT поза вжитком.
- **Запасні шляхи для пошкоджених метаданих**: резервні завантажувальні
  сектори (NTFS у кінці тому, FAT32 сектор 6, exFAT сектор 12), друга копія
  FAT, `$MFTMirr`, пошук записів MFT за сигнатурою, коли `$MFT` зник, пошук
  осиротілих каталогів після швидкого форматування, резервна GPT.
- **NTFS повністю**: runlist, розріджені ділянки, initialized size, стиснення
  LZNT1.
- **На пристрій нічого не пишеться**, а зіпсовані дані не викликають panic.
  Без залежностей, без `unsafe`.

Один API на всі три ФС: `Volume::open` → `Volume::scan` →
`Volume::file_reader` / `Volume::read_file`.

## Чим відрізняється від `ntfs`, `fatfs`, `exfat`

Ті крейти розраховані на **здорові** томи: читання й запис наявних файлів.
`fsrescue` — навпаки: лише читання, зате видалене, пошкоджене і частково
нечитане. Якщо треба просто прочитати файл зі здорового образу — беріть їх.

## Встановлення

```toml
[dependencies]
fsrescue = "0.1"
```

## Приклад

```rust
use fsrescue::{FileDevice, ScanMode, Volume};

let dev = FileDevice::open("disk.img")?;
let (mut volume, location) = Volume::open_disk(dev)?; // MBR/GPT або голий том
println!("{} на зсуві {}", location.filesystem, location.offset);

let scan = volume.scan(ScanMode::Normal)?;
for entry in scan.deleted_files() {
    let data = volume.read_file(entry)?;
    println!("{}: {} байт, нечитано {}", entry.name, data.bytes.len(), data.lost_bytes);
}
# Ok::<(), Box<dyn std::error::Error>>(())
```

Готовий приклад: `cargo run --example list_deleted -- disk.img --deep --read`.

Відкриття фізичних дисків — платформний код, його лишено викликачеві:
реалізуйте `BlockDevice` для свого дескриптора (і загорніть в `AlignedDevice`,
якщо він приймає лише вирівняні за сектором читання).

## Features

- `carve` — вирізання файлів за сигнатурами (JPEG, PNG, PDF, ZIP, …), коли
  метаданих ФС не лишилось зовсім. Вимкнено за замовчуванням.

## Походження

Винесено з [flashrec](https://github.com/RiasJ1Dar/flashrec) — програми для
відновлення файлів з флешок, що відмовляють. Там є сирий доступ до дисків
Windows і зняття образу з урахуванням битих секторів.

## Ліцензія

На ваш вибір: [MIT](LICENSE-MIT) або [Apache-2.0](LICENSE-APACHE).
