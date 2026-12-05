using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32;

namespace Phrasia;
/// <summary>Master-password strength policy: entropy estimation and validation rules</summary>
public static class MasterPasswordPolicy
{
    // The suggested master password ("Suggest a strong password")
    private const int SuggestionWords = 5;
    private const int SuggestionMinWordLength = 3;
    private const int SuggestionMaxWordLength = 10;
    private const string SuggestionSeparator = ".";
    private const int SuggestionDigits = 2;

    /// <summary>Minimum master-password length: as long as the shortest password the suggestion can produce (5 words * 3 letters + 4 separators + 2 digits = 21), so a typed password is never shorter than a generated one</summary>
    public static readonly int MinLength =
        SuggestionWords * SuggestionMinWordLength + (SuggestionWords - 1) * SuggestionSeparator.Length + SuggestionDigits;

    /// <summary>Minimum estimated strength (bits) of a master password</summary>
    public const double MinBits = 70;

    /// <summary>Generates a strong master password: 5 random words from the large Slovak list (without diacritics, so it can be typed on any keyboard), random case, "." separators and 2 digits after one word (≈ 90 bits)</summary>
    public static string Suggest()
    {
        var generator = new PassphraseGenerator(
            WordLists.SlovakLarge.Select(WordLists.RemoveDiacritics),
            new GeneratorOptions
            {
                WordCount = SuggestionWords,
                MinWordLength = SuggestionMinWordLength,
                MaxWordLength = SuggestionMaxWordLength,
                Case = CaseMode.Random,
                SeparatorMode = SeparatorMode.Fixed,
                Separator = SuggestionSeparator,
                Numbers = NumberMode.OneWord,
                DigitCount = SuggestionDigits,
                RandomSource = EntropyPool.GetInt32 // OS CSPRNG mixed with the user's mouse entropy
            });
        string pw = generator.Generate();
        for (int i = 0; i < 100 && Validate(pw) is not null; i++) pw = generator.Generate(); // safety net
        return pw;
    }

    /// <summary>Rough password-strength estimate (length * log2 of the alphabet size) with a penalty for repeated characters</summary>
    public static double EstimateBits(string pw)
    {
        if (string.IsNullOrEmpty(pw)) return 0;
        int pool = 0;
        if (pw.Any(char.IsAsciiLetterLower)) pool += 26;
        if (pw.Any(char.IsAsciiLetterUpper)) pool += 26;
        if (pw.Any(char.IsAsciiDigit)) pool += 10;
        if (pw.Any(c => c < 128 && !char.IsAsciiLetterOrDigit(c))) pool += 33;
        if (pw.Any(c => c >= 128)) pool += 50;

        int distinct = pw.Distinct().Count();
        double effectiveLength = Math.Min(pw.Length, distinct * 2.0); // "aaaaaaaaaaaa" is not strong
        return effectiveLength * Math.Log2(pool);
    }

    /// <summary>Settings -> Advanced -> "Remove Phrasia's safety limits" (only after the user's explicit consent): the length and strength requirements become advice instead of a rule</summary>
    public static bool AllowWeak { get; set; }

    /// <summary>What makes the password fall short of the policy (length/strength), or null if it meets it</summary>
    public static string? Weakness(string pw)
    {
        if (pw.Length < MinLength) return $"The password should be at least {MinLength} characters long.";
        if (EstimateBits(pw) < MinBits) return "The password is too weak – add more words or characters.";
        return null;
    }

    /// <summary>Returns an error message if the password may not be used, or null if it may</summary>
    public static string? Validate(string pw)
    {
        if (pw.Length == 0) return "Enter a password.";
        return AllowWeak ? null : Weakness(pw);
    }

    /// <summary>Live hint under a new password: the strength, the problem, or – with the limits off – the problem marked as allowed</summary>
    public static (string Text, int Level) Describe(string pw)
    {
        var weak = Weakness(pw);
        if (weak is null) return ($"Strength ≈ {EstimateBits(pw):F0} bits – good ✓", 0);
        if (AllowWeak) return ($"Weak (≈ {EstimateBits(pw):F0} bits): {weak} Allowed because the safety limits are off (Settings › Advanced).", 1);
        return (weak, 2);
    }

    /// <summary>Required seconds per guess for a password below the policy (default unlock ≈ 1 s, so 5* the work)</summary>
    public const double WeakSecondsPerGuess = 5;
    /// <summary>Required seconds per guess for a very weak password (below <see cref="VeryWeakBelowBits"/>)</summary>
    public const double VeryWeakSecondsPerGuess = 15;
    /// <summary>Below this many bits a password counts as very weak</summary>
    public const double VeryWeakBelowBits = 50;

    /// <summary>Seconds of Argon2id work per guess this password needs (0 = it meets the policy, no extra work needed)</summary>
    public static double RequiredSecondsPerGuess(string pw) =>
        Weakness(pw) is null ? 0
        : EstimateBits(pw) >= VeryWeakBelowBits ? WeakSecondsPerGuess : VeryWeakSecondsPerGuess;

    /// <summary>"at least 21 characters" for screen texts, or a recommendation when the limits are off</summary>
    public static string LengthText => AllowWeak
        ? $"{MinLength}+ characters recommended – the safety limits are off"
        : $"at least {MinLength} characters";
}