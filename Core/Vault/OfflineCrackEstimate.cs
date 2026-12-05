namespace Phrasia;

/// <summary>How fast someone could get to a password by guessing offline – against the vault (or a .phrx export) itself, where every guess costs one full Argon2id derivation</summary>
public static class OfflineCrackEstimate
{
    /// <summary>One attacker: label and speed relative to this PC</summary>
    public sealed record Attacker(string Name, double TimesThisPc);

    public static readonly IReadOnlyList<Attacker> Attackers =
    [
        new("this PC", 1),
        new("100 PCs like this", 100),
        new("a well-funded attacker (~100,000× this PC)", 100_000),
    ];

    /// <summary>Average time in seconds for <paramref name="attacker"/> to guess a password of <paramref name="bits"/></summary>
    public static double AverageSeconds(double bits, double secondsPerGuess, Attacker attacker) =>
        Math.Pow(2, Math.Max(0, bits - 1)) * Math.Max(secondsPerGuess, 1e-6) / attacker.TimesThisPc;

    /// <summary>"Offline guessing (… 5.2 s per guess on this PC): this PC ≈ …, 100 PCs ≈ …, …"</summary>
    /// <param name="what">What the attacker must have, e.g. "the vault file and this PC's device secret"</param>
    /// <param name="atLeast">True when <paramref name="secondsPerGuess"/> is a lower bound (shown as "at least")</param>
    public static string Describe(double bits, double secondsPerGuess, string what, bool atLeast = false)
    {
        string cost = secondsPerGuess >= 10 ? $"{secondsPerGuess:0}" : $"{secondsPerGuess:0.#}";
        string head = $"Time to guess it offline (if someone has {what}; {(atLeast ? "≥ " : "")}{cost} s per guess on this PC): ";

        var strongest = Attackers[^1];
        if (AverageSeconds(bits, secondsPerGuess, strongest) > AgeOfUniverseSeconds)
            return head + $"longer than the age of the universe, even for {strongest.Name}.";

        var parts = Attackers.Select(a =>
        {
            double t = AverageSeconds(bits, secondsPerGuess, a);
            return t > AgeOfUniverseSeconds
                ? $"{a.Name}: longer than the age of the universe"
                : $"{a.Name} ≈ {(atLeast ? "at least " : "")}{CrackTimeEstimator.FormatDuration(t)}";
        });
        return head + string.Join(" · ", parts) + ".";
    }

    /// <summary>~13.8 billion years – beyond it exact figures only make the text harder to read</summary>
    private const double AgeOfUniverseSeconds = 13.8e9 * 365.25 * 24 * 3600;
}