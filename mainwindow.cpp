#include "mainwindow.h"

#include <QApplication>
#include <QCoreApplication>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QGridLayout>
#include <QLineEdit>
#include <QPushButton>
#include <QLabel>
#include <QProgressBar>
#include <QPlainTextEdit>
#include <QFileDialog>
#include <QFile>
#include <QMessageBox>
#include <QSettings>
#include <QDir>
#include <QGroupBox>
#include <QFrame>

// Crypto++
#include <cryptopp/sha.h>
#include <cryptopp/aes.h>
#include <cryptopp/modes.h>
#include <cryptopp/filters.h>
#include <cryptopp/files.h>
#include <cryptopp/hex.h>
#include <cryptopp/hmac.h>
#include <cryptopp/osrng.h>
#include <cryptopp/cryptlib.h>

using namespace CryptoPP;

/* --------- Small helpers ---------- */

QString MainWindow::toHex(const QByteArray& bytes)
{
    std::string hex;
    StringSource ss(std::string(bytes.constData(), bytes.size()), true,
                    new HexEncoder(new StringSink(hex), false)); // false -> lowercase
    return QString::fromStdString(hex);
}

QByteArray MainWindow::readAll(const QString& path)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) return {};
    return f.readAll();
}

bool MainWindow::writeAll(const QString& path, const QByteArray& data)
{
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) return false;
    auto n = f.write(data);
    f.close();
    return n == data.size();
}

/* --------- Constructor ---------- */

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent),
    aesKeyLen(32),
    aesIvLen(16),
    hmacKeyLen(32)
{
    setWindowTitle("Crypto S/W App – Cards UI");

    // config path (next to exe)
    configPath = QDir(QCoreApplication::applicationDirPath()).filePath("config.ini");
    loadConfig();

    setCentralWidget(buildRoot());
}

/* --------- Config ---------- */

void MainWindow::loadConfig()
{
    // Defaults: AES-256-CBC (key 32B, IV 16B), HMAC-SHA256 key 32B
    QSettings ini(configPath, QSettings::IniFormat);
    ini.beginGroup("crypto");
    if (!QFile::exists(configPath)) {
        ini.setValue("aes_key_len", 32);
        ini.setValue("aes_iv_len", 16);
        ini.setValue("hmac_key_len", 32);
        ini.sync();
    }
    aesKeyLen  = ini.value("aes_key_len", 32).toInt();
    aesIvLen   = ini.value("aes_iv_len", 16).toInt();
    hmacKeyLen = ini.value("hmac_key_len", 32).toInt();
    ini.endGroup();
}

/* --------- Build root + cards ---------- */

static QGroupBox* makeCardShell(const QString& title)
{
    auto *box = new QGroupBox(title);
    box->setStyleSheet(
        "QGroupBox { font-weight: 600; border: 1px solid #666; border-radius: 10px; margin-top: 12px; padding-top: 8px; }"
        "QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 4px; }"
        );
    return box;
}

QWidget* MainWindow::buildRoot()
{
    QWidget *root = new QWidget(this);
    QVBoxLayout *v = new QVBoxLayout(root);

    // Helpful header
    auto *hdr = new QLabel(
        "Choose a feature card below. Each card tells you exactly what to upload and shows output + a short explanation.");
    hdr->setWordWrap(true);
    v->addWidget(hdr);

    // 2x3 grid (we use 5 cards; one empty slot)
    auto *grid = new QGridLayout();
    grid->setHorizontalSpacing(16);
    grid->setVerticalSpacing(16);

    buildKeyGenCard();    grid->addWidget(cardKeyGen.box,   0, 0);
    buildEncryptCard();   grid->addWidget(cardEncrypt.box,  0, 1);
    buildDecryptCard();   grid->addWidget(cardDecrypt.box,  1, 0);
    buildSha256Card();    grid->addWidget(cardSha256.box,   1, 1);
    buildHmacCard();      grid->addWidget(cardHmac.box,     2, 0, 1, 2);

    v->addLayout(grid);
    return root;
}

/* --------- Reusable UI helpers ---------- */

void MainWindow::wireBrowse(QLineEdit* target, QWidget* parent, const QString& title)
{
    QObject::connect(target, &QLineEdit::textChanged, [target]() {
        target->setToolTip(target->text());
    });
    QObject::connect(target, &QLineEdit::editingFinished, [target]() {
        target->setToolTip(target->text());
    });
    // separate Browse button is wired explicitly in build functions
    Q_UNUSED(parent); Q_UNUSED(title);
}

void MainWindow::setBusy(Card& c, bool busy)
{
    c.bar->setVisible(busy);
    c.bar->setRange(0, busy ? 0 : 1);
    c.run->setEnabled(!busy);
    if (c.save) c.save->setEnabled(!busy);
}

void MainWindow::clearOutput(Card& c)
{
    c.rawBytes.clear();
    if (c.out) c.out->clear();
    if (c.status) c.status->setText("Status: Ready");
}

/* --------- KeyGen Card ---------- */

void MainWindow::buildKeyGenCard()
{
    cardKeyGen.box = makeCardShell("Symmetric-Key generation");
    auto *lay = new QGridLayout(cardKeyGen.box);
    int r = 0;

    auto *szLbl = new QLabel(
        QString("Key length: %1 B, IV length: %2 B (from config.ini)")
            .arg(aesKeyLen).arg(aesIvLen));
    lay->addWidget(szLbl, r++, 0, 1, 3);

    cardKeyGen.run  = new QPushButton("Generate Key + IV");
    cardKeyGen.save = new QPushButton("Save Key & IV…");
    cardKeyGen.save->setEnabled(false);

    cardKeyGen.status = new QLabel("Status: Ready");
    cardKeyGen.bar = new QProgressBar; cardKeyGen.bar->setVisible(false);

    cardKeyGen.out = new QPlainTextEdit; cardKeyGen.out->setReadOnly(true);
    cardKeyGen.out->setPlaceholderText("Hex view of generated key and IV will appear here…");

    cardKeyGen.info = new QLabel(
        "What is this? A random AES key and IV for AES-256-CBC. "
        "Keep the key secret; IV is not secret but must be unique per encryption.");
    cardKeyGen.info->setWordWrap(true);

    lay->addWidget(cardKeyGen.run,    r, 0);
    lay->addWidget(cardKeyGen.save,   r++, 1);
    lay->addWidget(cardKeyGen.status, r, 0);
    lay->addWidget(cardKeyGen.bar,    r++, 1);
    lay->addWidget(cardKeyGen.out,    r++, 0, 1, 3);
    lay->addWidget(cardKeyGen.info,   r++, 0, 1, 3);

    connect(cardKeyGen.run,  &QPushButton::clicked, this, &MainWindow::runKeyGen);
    connect(cardKeyGen.save, &QPushButton::clicked, this, &MainWindow::saveKeyGen);
}

void MainWindow::runKeyGen()
{
    setBusy(cardKeyGen, true);
    clearOutput(cardKeyGen);

    try {
        AutoSeededRandomPool prng;
        SecByteBlock key((size_t)aesKeyLen), iv((size_t)aesIvLen);
        prng.GenerateBlock(key, key.size());
        prng.GenerateBlock(iv,  iv.size());

        QByteArray keyBA((const char*)key.data(), (int)key.size());
        QByteArray ivBA ((const char*)iv.data(),  (int)iv.size());
        cardKeyGen.rawBytes = keyBA + ivBA; // just to keep something; we save both separately

        cardKeyGen.out->setPlainText(
            QString("Key (%1 B): %2\nIV (%3 B): %4")
                .arg(keyBA.size()).arg(toHex(keyBA))
                .arg(ivBA.size()).arg(toHex(ivBA)));

        cardKeyGen.status->setText("Status: Generated (not saved yet).");
        cardKeyGen.save->setEnabled(true);

        // stash in widget properties for save step
        cardKeyGen.out->setProperty("key_bytes", keyBA);
        cardKeyGen.out->setProperty("iv_bytes",  ivBA);
    }
    catch (const CryptoPP::Exception& e) {
        QMessageBox::critical(this, "Crypto++ error", e.what());
        cardKeyGen.status->setText("Status: Error.");
    }
    catch (const std::exception& e) {
        QMessageBox::critical(this, "Error", e.what());
        cardKeyGen.status->setText("Status: Error.");
    }

    setBusy(cardKeyGen, false);
}

void MainWindow::saveKeyGen()
{
    auto keyBA = cardKeyGen.out->property("key_bytes").toByteArray();
    auto ivBA  = cardKeyGen.out->property("iv_bytes").toByteArray();
    if (keyBA.isEmpty() || ivBA.isEmpty()) {
        QMessageBox::information(this, "Nothing to save", "Generate first.");
        return;
    }

    const QString base = QFileDialog::getSaveFileName(this, "Save AES key", "", "Binary (*.bin);;All files (*.*)");
    if (base.isEmpty()) return;

    QString keyOut = base;
    QString ivOut;
    if (keyOut.endsWith(".bin", Qt::CaseInsensitive)) {
        ivOut = keyOut; ivOut.chop(4); ivOut += "_iv.bin";
    } else {
        ivOut = keyOut + "_iv.bin";
    }

    if (!writeAll(keyOut, keyBA)) { QMessageBox::critical(this, "Error", "Failed to write key file."); return; }
    if (!writeAll(ivOut,  ivBA))  { QMessageBox::critical(this, "Error", "Failed to write IV file.");  return; }

    cardKeyGen.status->setText("Status: Saved key & IV.");
}

/* --------- AES Encrypt Card ---------- */

void MainWindow::buildEncryptCard()
{
    cardEncrypt.box = makeCardShell("AES Encryption (CBC)");
    auto *lay = new QGridLayout(cardEncrypt.box);
    int r = 0;

    cardEncrypt.in1Lbl = new QLabel("Plaintext file:");
    cardEncrypt.in1    = new QLineEdit; cardEncrypt.in1->setPlaceholderText("Choose file to encrypt…");
    cardEncrypt.in1Browse = new QPushButton("Browse…");

    cardEncrypt.in2Lbl = new QLabel(QString("AES key (.bin, %1 B):").arg(aesKeyLen));
    cardEncrypt.in2    = new QLineEdit; cardEncrypt.in2->setPlaceholderText("Select key file…");
    cardEncrypt.in2Browse = new QPushButton("Browse…");

    cardEncrypt.in3Lbl = new QLabel(QString("IV (.bin, %1 B):").arg(aesIvLen));
    cardEncrypt.in3    = new QLineEdit; cardEncrypt.in3->setPlaceholderText("Select IV file…");
    cardEncrypt.in3Browse = new QPushButton("Browse…");

    cardEncrypt.run  = new QPushButton("Encrypt & Save…");
    cardEncrypt.save = nullptr; // output is directly the saved ciphertext
    cardEncrypt.status = new QLabel("Status: Ready");
    cardEncrypt.bar = new QProgressBar; cardEncrypt.bar->setVisible(false);
    cardEncrypt.out = new QPlainTextEdit; cardEncrypt.out->setReadOnly(true);
    cardEncrypt.out->setPlaceholderText("Output path and details will appear here…");

    cardEncrypt.info = new QLabel(
        "What is this? AES-256 in CBC mode. Requires a 32-byte key and 16-byte IV. "
        "CBC provides confidentiality; use HMAC for integrity/authenticity.");
    cardEncrypt.info->setWordWrap(true);

    lay->addWidget(cardEncrypt.in1Lbl,   r, 0); lay->addWidget(cardEncrypt.in1, r, 1); lay->addWidget(cardEncrypt.in1Browse, r++, 2);
    lay->addWidget(cardEncrypt.in2Lbl,   r, 0); lay->addWidget(cardEncrypt.in2, r, 1); lay->addWidget(cardEncrypt.in2Browse, r++, 2);
    lay->addWidget(cardEncrypt.in3Lbl,   r, 0); lay->addWidget(cardEncrypt.in3, r, 1); lay->addWidget(cardEncrypt.in3Browse, r++, 2);
    lay->addWidget(cardEncrypt.run,      r, 0);
    lay->addWidget(cardEncrypt.status,   r, 1);
    lay->addWidget(cardEncrypt.bar,      r++, 2);
    lay->addWidget(cardEncrypt.out,      r++, 0, 1, 3);
    lay->addWidget(cardEncrypt.info,     r++, 0, 1, 3);

    wireBrowse(cardEncrypt.in1, this, "Choose plaintext");
    wireBrowse(cardEncrypt.in2, this, "Choose AES key");
    wireBrowse(cardEncrypt.in3, this, "Choose IV");
    connect(cardEncrypt.in1Browse, &QPushButton::clicked, this, [this]() {
        auto p = QFileDialog::getOpenFileName(this, "Choose plaintext file");
        if (!p.isEmpty()) cardEncrypt.in1->setText(p);
    });
    connect(cardEncrypt.in2Browse, &QPushButton::clicked, this, [this]() {
        auto p = QFileDialog::getOpenFileName(this, "Choose AES key (binary)");
        if (!p.isEmpty()) cardEncrypt.in2->setText(p);
    });
    connect(cardEncrypt.in3Browse, &QPushButton::clicked, this, [this]() {
        auto p = QFileDialog::getOpenFileName(this, "Choose IV (binary)");
        if (!p.isEmpty()) cardEncrypt.in3->setText(p);
    });

    connect(cardEncrypt.run, &QPushButton::clicked, this, &MainWindow::runEncrypt);
}

void MainWindow::runEncrypt()
{
    setBusy(cardEncrypt, true);
    clearOutput(cardEncrypt);

    const QString in  = cardEncrypt.in1->text().trimmed();
    const QString k   = cardEncrypt.in2->text().trimmed();
    const QString ivp = cardEncrypt.in3->text().trimmed();
    if (in.isEmpty() || k.isEmpty() || ivp.isEmpty()) {
        QMessageBox::warning(this, "Missing input", "Please select plaintext, key and IV.");
        setBusy(cardEncrypt, false); return;
    }

    QByteArray key = readAll(k), iv = readAll(ivp);
    if (key.size() != aesKeyLen) { QMessageBox::critical(this, "Key size", "AES key size mismatch."); setBusy(cardEncrypt, false); return; }
    if (iv.size()  != aesIvLen)  { QMessageBox::critical(this, "IV size",  "AES IV size mismatch.");  setBusy(cardEncrypt, false); return; }

    const QString saveAs = QFileDialog::getSaveFileName(this, "Save ciphertext", in + ".enc");
    if (saveAs.isEmpty()) { cardEncrypt.status->setText("Status: Canceled."); setBusy(cardEncrypt, false); return; }

    try {
        CBC_Mode<AES>::Encryption enc;
        enc.SetKeyWithIV(reinterpret_cast<const byte*>(key.constData()), key.size(),
                         reinterpret_cast<const byte*>(iv.constData()),  iv.size());

        FileSource fs(in.toStdString().c_str(), true,
                      new StreamTransformationFilter(enc, new FileSink(saveAs.toStdString().c_str())));

        cardEncrypt.out->setPlainText("Encrypted file saved to:\n" + saveAs);
        cardEncrypt.status->setText("Status: Done (Encrypt).");
    }
    catch (const CryptoPP::Exception& e) {
        QMessageBox::critical(this, "Crypto++ error", e.what());
        cardEncrypt.status->setText("Status: Error.");
    }
    catch (const std::exception& e) {
        QMessageBox::critical(this, "Error", e.what());
        cardEncrypt.status->setText("Status: Error.");
    }

    setBusy(cardEncrypt, false);
}

/* --------- AES Decrypt Card ---------- */

void MainWindow::buildDecryptCard()
{
    cardDecrypt.box = makeCardShell("AES Decryption (CBC)");
    auto *lay = new QGridLayout(cardDecrypt.box);
    int r = 0;

    cardDecrypt.in1Lbl = new QLabel("Ciphertext file (.enc):");
    cardDecrypt.in1    = new QLineEdit; cardDecrypt.in1->setPlaceholderText("Choose ciphertext to decrypt…");
    cardDecrypt.in1Browse = new QPushButton("Browse…");

    cardDecrypt.in2Lbl = new QLabel(QString("AES key (.bin, %1 B):").arg(aesKeyLen));
    cardDecrypt.in2    = new QLineEdit; cardDecrypt.in2->setPlaceholderText("Select key file…");
    cardDecrypt.in2Browse = new QPushButton("Browse…");

    cardDecrypt.in3Lbl = new QLabel(QString("IV (.bin, %1 B):").arg(aesIvLen));
    cardDecrypt.in3    = new QLineEdit; cardDecrypt.in3->setPlaceholderText("Select IV file…");
    cardDecrypt.in3Browse = new QPushButton("Browse…");

    cardDecrypt.run  = new QPushButton("Decrypt & Save…");
    cardDecrypt.save = nullptr;
    cardDecrypt.status = new QLabel("Status: Ready");
    cardDecrypt.bar = new QProgressBar; cardDecrypt.bar->setVisible(false);
    cardDecrypt.out = new QPlainTextEdit; cardDecrypt.out->setReadOnly(true);
    cardDecrypt.out->setPlaceholderText("Output path and details will appear here…");

    cardDecrypt.info = new QLabel(
        "What is this? Decrypts AES-256-CBC ciphertext using the same key and IV used for encryption.");
    cardDecrypt.info->setWordWrap(true);

    lay->addWidget(cardDecrypt.in1Lbl,   r, 0); lay->addWidget(cardDecrypt.in1, r, 1); lay->addWidget(cardDecrypt.in1Browse, r++, 2);
    lay->addWidget(cardDecrypt.in2Lbl,   r, 0); lay->addWidget(cardDecrypt.in2, r, 1); lay->addWidget(cardDecrypt.in2Browse, r++, 2);
    lay->addWidget(cardDecrypt.in3Lbl,   r, 0); lay->addWidget(cardDecrypt.in3, r, 1); lay->addWidget(cardDecrypt.in3Browse, r++, 2);
    lay->addWidget(cardDecrypt.run,      r, 0);
    lay->addWidget(cardDecrypt.status,   r, 1);
    lay->addWidget(cardDecrypt.bar,      r++, 2);
    lay->addWidget(cardDecrypt.out,      r++, 0, 1, 3);
    lay->addWidget(cardDecrypt.info,     r++, 0, 1, 3);

    wireBrowse(cardDecrypt.in1, this, "Choose ciphertext");
    wireBrowse(cardDecrypt.in2, this, "Choose AES key");
    wireBrowse(cardDecrypt.in3, this, "Choose IV");
    connect(cardDecrypt.in1Browse, &QPushButton::clicked, this, [this]() {
        auto p = QFileDialog::getOpenFileName(this, "Choose ciphertext file");
        if (!p.isEmpty()) cardDecrypt.in1->setText(p);
    });
    connect(cardDecrypt.in2Browse, &QPushButton::clicked, this, [this]() {
        auto p = QFileDialog::getOpenFileName(this, "Choose AES key (binary)");
        if (!p.isEmpty()) cardDecrypt.in2->setText(p);
    });
    connect(cardDecrypt.in3Browse, &QPushButton::clicked, this, [this]() {
        auto p = QFileDialog::getOpenFileName(this, "Choose IV (binary)");
        if (!p.isEmpty()) cardDecrypt.in3->setText(p);
    });

    connect(cardDecrypt.run, &QPushButton::clicked, this, &MainWindow::runDecrypt);
}

void MainWindow::runDecrypt()
{
    setBusy(cardDecrypt, true);
    clearOutput(cardDecrypt);

    const QString in  = cardDecrypt.in1->text().trimmed();
    const QString k   = cardDecrypt.in2->text().trimmed();
    const QString ivp = cardDecrypt.in3->text().trimmed();
    if (in.isEmpty() || k.isEmpty() || ivp.isEmpty()) {
        QMessageBox::warning(this, "Missing input", "Please select ciphertext, key and IV.");
        setBusy(cardDecrypt, false); return;
    }

    QByteArray key = readAll(k), iv = readAll(ivp);
    if (key.size() != aesKeyLen) { QMessageBox::critical(this, "Key size", "AES key size mismatch."); setBusy(cardDecrypt, false); return; }
    if (iv.size()  != aesIvLen)  { QMessageBox::critical(this, "IV size",  "AES IV size mismatch.");  setBusy(cardDecrypt, false); return; }

    const QString def = in.endsWith(".enc", Qt::CaseInsensitive)
                            ? in.left(in.size()-4) + ".dec"
                            : in + ".dec";
    const QString saveAs = QFileDialog::getSaveFileName(this, "Save plaintext", def);
    if (saveAs.isEmpty()) { cardDecrypt.status->setText("Status: Canceled."); setBusy(cardDecrypt, false); return; }

    try {
        CBC_Mode<AES>::Decryption dec;
        dec.SetKeyWithIV(reinterpret_cast<const byte*>(key.constData()), key.size(),
                         reinterpret_cast<const byte*>(iv.constData()),  iv.size());

        FileSource fs(in.toStdString().c_str(), true,
                      new StreamTransformationFilter(dec, new FileSink(saveAs.toStdString().c_str())));

        cardDecrypt.out->setPlainText("Decrypted file saved to:\n" + saveAs);
        cardDecrypt.status->setText("Status: Done (Decrypt).");
    }
    catch (const CryptoPP::Exception& e) {
        QMessageBox::critical(this, "Crypto++ error", e.what());
        cardDecrypt.status->setText("Status: Error.");
    }
    catch (const std::exception& e) {
        QMessageBox::critical(this, "Error", e.what());
        cardDecrypt.status->setText("Status: Error.");
    }

    setBusy(cardDecrypt, false);
}

/* --------- SHA-256 Card ---------- */

void MainWindow::buildSha256Card()
{
    cardSha256.box = makeCardShell("SHA-256 Digest");
    auto *lay = new QGridLayout(cardSha256.box);
    int r = 0;

    cardSha256.in1Lbl = new QLabel("Input file:");
    cardSha256.in1    = new QLineEdit; cardSha256.in1->setPlaceholderText("Choose file to hash…");
    cardSha256.in1Browse = new QPushButton("Browse…");

    cardSha256.run  = new QPushButton("Generate SHA-256");
    cardSha256.save = new QPushButton("Save digest…"); cardSha256.save->setEnabled(false);

    cardSha256.status = new QLabel("Status: Ready");
    cardSha256.bar    = new QProgressBar; cardSha256.bar->setVisible(false);
    cardSha256.out    = new QPlainTextEdit; cardSha256.out->setReadOnly(true);
    cardSha256.out->setPlaceholderText("Hex digest will appear here…");

    cardSha256.info = new QLabel(
        "What is this? SHA-256 computes a 32-byte (256-bit) fingerprint of the file. "
        "Good for integrity; not a secret.");
    cardSha256.info->setWordWrap(true);

    lay->addWidget(cardSha256.in1Lbl,   r, 0); lay->addWidget(cardSha256.in1, r, 1); lay->addWidget(cardSha256.in1Browse, r++, 2);
    lay->addWidget(cardSha256.run,      r, 0);
    lay->addWidget(cardSha256.save,     r, 1);
    lay->addWidget(cardSha256.bar,      r++, 2);
    lay->addWidget(cardSha256.status,   r++, 0, 1, 3);
    lay->addWidget(cardSha256.out,      r++, 0, 1, 3);
    lay->addWidget(cardSha256.info,     r++, 0, 1, 3);

    wireBrowse(cardSha256.in1, this, "Choose input");
    connect(cardSha256.in1Browse, &QPushButton::clicked, this, [this]() {
        auto p = QFileDialog::getOpenFileName(this, "Choose file to hash");
        if (!p.isEmpty()) cardSha256.in1->setText(p);
    });

    connect(cardSha256.run,  &QPushButton::clicked, this, &MainWindow::runSha256);
    connect(cardSha256.save, &QPushButton::clicked, this, &MainWindow::saveSha256);
}

void MainWindow::runSha256()
{
    setBusy(cardSha256, true);
    clearOutput(cardSha256);

    const QString in = cardSha256.in1->text().trimmed();
    if (in.isEmpty()) { QMessageBox::warning(this, "Missing input", "Please choose a file."); setBusy(cardSha256, false); return; }

    try {
        SHA256 hash;
        std::string digest;
        FileSource fs(in.toStdString().c_str(), true,
                      new HashFilter(hash, new StringSink(digest)));

        cardSha256.rawBytes = QByteArray(digest.data(), (int)digest.size());
        cardSha256.out->setPlainText(toHex(cardSha256.rawBytes));
        cardSha256.status->setText("Status: Done (SHA-256).");
        cardSha256.save->setEnabled(true);
    }
    catch (const CryptoPP::Exception& e) {
        QMessageBox::critical(this, "Crypto++ error", e.what());
        cardSha256.status->setText("Status: Error.");
    }
    catch (const std::exception& e) {
        QMessageBox::critical(this, "Error", e.what());
        cardSha256.status->setText("Status: Error.");
    }

    setBusy(cardSha256, false);
}

void MainWindow::saveSha256()
{
    if (cardSha256.rawBytes.isEmpty() && cardSha256.out->toPlainText().isEmpty()) {
        QMessageBox::information(this, "Nothing to save", "Generate a digest first.");
        return;
    }
    const QString out = QFileDialog::getSaveFileName(this, "Save digest", "", "Text files (*.txt);;All files (*.*)");
    if (out.isEmpty()) return;

    QFile g(out);
    if (!g.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        QMessageBox::critical(this, "Error", "Cannot write file.");
        return;
    }
    if (!cardSha256.rawBytes.isEmpty())
        g.write(cardSha256.rawBytes.toHex());
    else
        g.write(cardSha256.out->toPlainText().toUtf8());
    g.close();

    cardSha256.status->setText("Status: Saved → " + out);
}

/* --------- HMAC Card ---------- */

void MainWindow::buildHmacCard()
{
    cardHmac.box = makeCardShell("HMAC-SHA256");
    auto *lay = new QGridLayout(cardHmac.box);
    int r = 0;

    cardHmac.in1Lbl = new QLabel("Input file:");
    cardHmac.in1    = new QLineEdit; cardHmac.in1->setPlaceholderText("Choose file to MAC…");
    cardHmac.in1Browse = new QPushButton("Browse…");

    cardHmac.in2Lbl = new QLabel(QString("HMAC key (.bin, %1 B):").arg(hmacKeyLen));
    cardHmac.in2    = new QLineEdit; cardHmac.in2->setPlaceholderText("Select HMAC key…");
    cardHmac.in2Browse = new QPushButton("Browse…");

    cardHmac.run  = new QPushButton("Compute HMAC-SHA256");
    cardHmac.save = new QPushButton("Save MAC…"); cardHmac.save->setEnabled(false);

    cardHmac.status = new QLabel("Status: Ready");
    cardHmac.bar    = new QProgressBar; cardHmac.bar->setVisible(false);
    cardHmac.out    = new QPlainTextEdit; cardHmac.out->setReadOnly(true);
    cardHmac.out->setPlaceholderText("Hex MAC will appear here…");

    cardHmac.info = new QLabel(
        "What is this? HMAC provides integrity + authentication (detects tampering) using a shared secret key. "
        "Verify by recomputing HMAC and comparing.");
    cardHmac.info->setWordWrap(true);

    lay->addWidget(cardHmac.in1Lbl,   r, 0); lay->addWidget(cardHmac.in1, r, 1); lay->addWidget(cardHmac.in1Browse, r++, 2);
    lay->addWidget(cardHmac.in2Lbl,   r, 0); lay->addWidget(cardHmac.in2, r, 1); lay->addWidget(cardHmac.in2Browse, r++, 2);
    lay->addWidget(cardHmac.run,      r, 0);
    lay->addWidget(cardHmac.save,     r, 1);
    lay->addWidget(cardHmac.bar,      r++, 2);
    lay->addWidget(cardHmac.status,   r++, 0, 1, 3);
    lay->addWidget(cardHmac.out,      r++, 0, 1, 3);
    lay->addWidget(cardHmac.info,     r++, 0, 1, 3);

    wireBrowse(cardHmac.in1, this, "Choose input");
    wireBrowse(cardHmac.in2, this, "Choose HMAC key");
    connect(cardHmac.in1Browse, &QPushButton::clicked, this, [this]() {
        auto p = QFileDialog::getOpenFileName(this, "Choose file to MAC");
        if (!p.isEmpty()) cardHmac.in1->setText(p);
    });
    connect(cardHmac.in2Browse, &QPushButton::clicked, this, [this]() {
        auto p = QFileDialog::getOpenFileName(this, "Choose HMAC key (binary)");
        if (!p.isEmpty()) cardHmac.in2->setText(p);
    });

    connect(cardHmac.run,  &QPushButton::clicked, this, &MainWindow::runHmac);
    connect(cardHmac.save, &QPushButton::clicked, this, &MainWindow::saveHmac);
}

void MainWindow::runHmac()
{
    setBusy(cardHmac, true);
    clearOutput(cardHmac);

    const QString in = cardHmac.in1->text().trimmed();
    const QString k  = cardHmac.in2->text().trimmed();
    if (in.isEmpty() || k.isEmpty()) {
        QMessageBox::warning(this, "Missing input", "Please choose input file and HMAC key.");
        setBusy(cardHmac, false); return;
    }

    QByteArray key = readAll(k);
    if (key.size() != hmacKeyLen) {
        QMessageBox::critical(this, "Key size",
                              QString("HMAC key size mismatch. Expected %1 bytes.").arg(hmacKeyLen));
        setBusy(cardHmac, false); return;
    }

    try {
        HMAC<SHA256> hmac(reinterpret_cast<const byte*>(key.constData()), key.size());
        std::string mac;
        FileSource fs(in.toStdString().c_str(), true,
                      new HashFilter(hmac, new StringSink(mac)));

        cardHmac.rawBytes = QByteArray(mac.data(), (int)mac.size());
        cardHmac.out->setPlainText(toHex(cardHmac.rawBytes));
        cardHmac.status->setText("Status: Done (HMAC).");
        cardHmac.save->setEnabled(true);
    }
    catch (const CryptoPP::Exception& e) {
        QMessageBox::critical(this, "Crypto++ error", e.what());
        cardHmac.status->setText("Status: Error.");
    }
    catch (const std::exception& e) {
        QMessageBox::critical(this, "Error", e.what());
        cardHmac.status->setText("Status: Error.");
    }

    setBusy(cardHmac, false);
}

void MainWindow::saveHmac()
{
    if (cardHmac.rawBytes.isEmpty() && cardHmac.out->toPlainText().isEmpty()) {
        QMessageBox::information(this, "Nothing to save", "Compute a MAC first.");
        return;
    }
    const QString out = QFileDialog::getSaveFileName(this, "Save MAC", "", "Text files (*.txt);;All files (*.*)");
    if (out.isEmpty()) return;

    QFile g(out);
    if (!g.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        QMessageBox::critical(this, "Error", "Cannot write file.");
        return;
    }
    if (!cardHmac.rawBytes.isEmpty())
        g.write(cardHmac.rawBytes.toHex());
    else
        g.write(cardHmac.out->toPlainText().toUtf8());
    g.close();

    cardHmac.status->setText("Status: Saved → " + out);
}
