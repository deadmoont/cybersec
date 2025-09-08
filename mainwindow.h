#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QByteArray>
#include <QString>

class QGroupBox;
class QLineEdit;
class QPushButton;
class QLabel;
class QProgressBar;
class QPlainTextEdit;

class MainWindow : public QMainWindow
{
    Q_OBJECT
public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override = default;

private:
    /* ---------- Shared helpers ---------- */
    void loadConfig();                                      // creates config.ini with defaults if missing
    static QByteArray readAll(const QString& path);
    static bool       writeAll(const QString& path, const QByteArray& data);
    static QString    toHex(const QByteArray& bytes);

    /* ---------- UI “Card” struct ---------- */
    struct Card {
        QGroupBox     *box = nullptr;

        // Optional inputs (some cards use fewer rows)
        QLabel        *in1Lbl = nullptr; QLineEdit *in1 = nullptr; QPushButton *in1Browse = nullptr;
        QLabel        *in2Lbl = nullptr; QLineEdit *in2 = nullptr; QPushButton *in2Browse = nullptr;
        QLabel        *in3Lbl = nullptr; QLineEdit *in3 = nullptr; QPushButton *in3Browse = nullptr;

        QPushButton   *run = nullptr;
        QPushButton   *save = nullptr;
        QLabel        *status = nullptr;
        QProgressBar  *bar = nullptr;
        QPlainTextEdit *out = nullptr;
        QLabel        *info = nullptr;

        // Storage for raw outputs (digests/MACs) if any
        QByteArray     rawBytes;
    };

    /* ---------- Cards ---------- */
    Card cardKeyGen;
    Card cardEncrypt;
    Card cardDecrypt;
    Card cardSha256;
    Card cardHmac;

    /* ---------- Config ---------- */
    QString   configPath;
    int       aesKeyLen;   // bytes (default 32 for AES-256)
    int       aesIvLen;    // bytes (default 16)
    int       hmacKeyLen;  // bytes (default 32)

    /* ---------- Builders ---------- */
    QWidget* buildRoot();
    void buildKeyGenCard();
    void buildEncryptCard();
    void buildDecryptCard();
    void buildSha256Card();
    void buildHmacCard();

    /* ---------- Small utilities ---------- */
    static void wireBrowse(QLineEdit* target, QWidget* parent, const QString& title);
    static void setBusy(Card& c, bool busy);
    void clearOutput(Card& c);

private slots:
    /* ---------- Actions per card ---------- */
    void runKeyGen();
    void saveKeyGen();  // saves both key & IV after generation

    void runEncrypt();
    void runDecrypt();

    void runSha256();
    void saveSha256();

    void runHmac();
    void saveHmac();
};

#endif // MAINWINDOW_H
