using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Phrasia;

/// <summary>The export password does not open the .phrx file (or the file was modified)</summary>
public sealed class WrongExportPasswordException : Exception
{
    public WrongExportPasswordException()
        : base("The export password is wrong, or the file was changed or damaged.") { }
}

/// <summary>What a .phrx file contains once decrypted</summary>
public sealed class VaultExportContent
{
    public List<VaultEntry> Entries { get; init; } = new();
    public DateTime ExportedAt { get; init; }
    public string AppVersion { get; init; } = "";
    public string KdfDescription { get; init; } = "";
}

/// <summary>Encrypted, portable export of vault items – the ".phrx" file</summary>
public static class VaultExport
{
    public const string FileExtension = ".phrx";
    public const string FileFilter = "Phrasia encrypted export (*.phrx)|*.phrx";

    private static readonly byte[] Magic = "PHRASIA-EXPORT"u8.ToArray();
    private const byte Version = 1;
    private const byte AlgArgon2idChaCha20Poly1305 = 1;
    private const int SaltSize = 32, NonceSize = 12, TagSize = 16, KeySize = 32;
    private static readonly int HeaderSize = Magic.Length + 2 + 12 + SaltSize + NonceSize;
    private static readonly byte[] HkdfInfo = "Phrasia encrypted export v1 | ChaCha20-Poly1305"u8.ToArray();

    /// <summary>Largest export accepted when reading (a vault of tens of thousands of items is far smaller)</summary>
    private const long MaxFileBytes = 256L * 1024 * 1024;

    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = false,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
    };

    /// <summary>On-disk JSON payload (inside the encryption)</summary>
    private sealed class Payload
    {
        public string Format { get; set; } = "phrasia-export";
        public int FormatVersion { get; set; } = 1;
        public string App { get; set; } = "";
        public DateTime Exported { get; set; }
        public List<VaultEntry> Entries { get; set; } = new();
    }

    /// <summary>True if the file starts with the .phrx signature (used to recognize it regardless of extension)</summary>
    public static bool IsExportFile(string path)
    {
        Span<byte> head = stackalloc byte[14];
        using var fs = File.OpenRead(path);
        return fs.Read(head) == head.Length && head.SequenceEqual(Magic);
    }

    /// <summary>Encrypts <paramref name="entries"/> with <paramref name="password"/> and writes the file atomically</summary>
    public static void Write(string path, IReadOnlyCollection<VaultEntry> entries, string password, Argon2Params kdf, string appVersion)
    {
        ArgumentException.ThrowIfNullOrEmpty(password);
        if (!kdf.IsPlausible) throw new ArgumentException("Unsupported Argon2id parameters.", nameof(kdf));

        var payload = new Payload { App = appVersion, Exported = DateTime.UtcNow, Entries = entries.ToList() };
        byte[] plain = JsonSerializer.SerializeToUtf8Bytes(payload, Json);
        byte[]? key = null;
        try
        {
            var header = new byte[HeaderSize];
            int o = 0;
            Magic.CopyTo(header, o); o += Magic.Length;
            header[o++] = Version;
            header[o++] = AlgArgon2idChaCha20Poly1305;
            BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(o), (uint)kdf.MemoryKiB); o += 4;
            BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(o), (uint)kdf.Passes); o += 4;
            BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(o), (uint)kdf.Lanes); o += 4;
            EntropyPool.Fill(header.AsSpan(o, SaltSize));
            var salt = header.AsSpan(o, SaltSize).ToArray(); o += SaltSize;
            EntropyPool.Fill(header.AsSpan(o, NonceSize));
            var nonce = header.AsSpan(o, NonceSize);

            key = DeriveKey(password, salt, kdf);
            var output = new byte[HeaderSize + plain.Length + TagSize];
            header.CopyTo(output, 0);
            ChaCha20Poly1305Aead.Encrypt(key, nonce, plain,
                output.AsSpan(HeaderSize, plain.Length), output.AsSpan(HeaderSize + plain.Length, TagSize), header);

            DurableFile.WriteAllBytes(path, output);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
            if (key is not null) CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Decrypts a .phrx file</summary>
    /// <exception cref="WrongExportPasswordException">Wrong password, or the file was modified</exception>
    /// <exception cref="InvalidDataException">Not a Phrasia export, a newer format, or damaged</exception>
    public static VaultExportContent Read(string path, string password)
    {
        var info = new FileInfo(path);
        if (!info.Exists) throw new FileNotFoundException("The file does not exist.", path);
        if (info.Length > MaxFileBytes) throw new InvalidDataException("The file is too large to be a Phrasia export.");
        var file = File.ReadAllBytes(path);
        if (file.Length < HeaderSize + TagSize || !file.AsSpan(0, Magic.Length).SequenceEqual(Magic))
            throw new InvalidDataException("This is not a Phrasia encrypted export (.phrx).");

        int o = Magic.Length;
        byte version = file[o++], alg = file[o++];
        if (version != Version || alg != AlgArgon2idChaCha20Poly1305)
            throw new InvalidDataException($"This export was made by a newer Phrasia (format {version}.{alg}). Update Phrasia and try again.");
        var kdf = new Argon2Params(
            (int)Math.Min(BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan(o)), int.MaxValue),
            (int)Math.Min(BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan(o + 4)), int.MaxValue),
            (int)Math.Min(BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan(o + 8)), int.MaxValue));
        o += 12;
        // a tampered header must not make us allocate gigabytes or spin for minutes
        if (!kdf.IsPlausible) throw new InvalidDataException("The export file is damaged (invalid key-derivation parameters).");
        var salt = file.AsSpan(o, SaltSize).ToArray(); o += SaltSize;
        var nonce = file.AsSpan(o, NonceSize).ToArray();

        int ctLength = file.Length - HeaderSize - TagSize;
        var plain = new byte[ctLength];
        var key = DeriveKey(password, salt, kdf);
        try
        {
            try
            {
                ChaCha20Poly1305Aead.Decrypt(key, nonce, file.AsSpan(HeaderSize, ctLength),
                    file.AsSpan(HeaderSize + ctLength, TagSize), plain, file.AsSpan(0, HeaderSize));
            }
            catch (CryptographicException)
            {
                throw new WrongExportPasswordException();
            }

            Payload payload;
            try
            {
                payload = JsonSerializer.Deserialize<Payload>(plain, Json)
                          ?? throw new InvalidDataException("The export is empty.");
            }
            catch (JsonException ex)
            {
                throw new InvalidDataException("The export contents are not valid.", ex);
            }
            if (payload.Format != "phrasia-export" || payload.FormatVersion != 1)
                throw new InvalidDataException("The export contents are in an unknown format.");

            return new VaultExportContent
            {
                Entries = payload.Entries.Where(e => e is not null).ToList(),
                ExportedAt = payload.Exported.ToLocalTime(),
                AppVersion = payload.App,
                KdfDescription = kdf.ToString(),
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Argon2id(password, salt, parameters) → HKDF-SHA256 (format label) → 32-byte key</summary>
    private static byte[] DeriveKey(string password, byte[] salt, Argon2Params p)
    {
        var ikm = Argon2Kdf.Derive(password, salt, p.MemoryKiB, p.Passes, p.Lanes, KeySize);
        try
        {
            var key = new byte[KeySize];
            HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, key, salt, HkdfInfo);
            return key;
        }
        finally { CryptographicOperations.ZeroMemory(ikm); }
    }
}
