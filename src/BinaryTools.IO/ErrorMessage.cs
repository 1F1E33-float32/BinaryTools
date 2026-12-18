namespace BinaryTools.IO;

/// <summary>Formats an exception together with its inner causes, so a wrapped network or I/O error keeps the original reason.</summary>
public static class ErrorMessage
{
    /// <summary>Formats the exception type, messages and original stack traces for display in task failures.</summary>
    public static string Describe(Exception error) => error.ToString();

    /// <summary>Joins the causes for a wrapping exception's message without embedding stack traces in it.</summary>
    public static string DescribeCauses(Exception error)
    {
        string text = error.Message;
        for (Exception? inner = error.InnerException; inner is not null; inner = inner.InnerException)
        {
            if (!text.Contains(inner.Message, StringComparison.Ordinal))
            {
                text = $"{text} → {inner.Message}";
            }
        }
        return text;
    }
}
