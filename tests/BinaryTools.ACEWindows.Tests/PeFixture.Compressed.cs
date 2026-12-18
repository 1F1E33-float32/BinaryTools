namespace BinaryTools.ACEWindows.Tests;

internal static partial class PeFixture
{
    // Synthetic raw LZMA streams: 512 code bytes, a 32-ordinal import recipe and its flat metadata directory.
    internal static byte[] CodeWrapper => Convert.FromBase64String("+FdXV1QCAACdFYZND/V/0ABIb/u+rPCYh////ueAAA==");
    internal static byte[] RecipeWrapper =>
        Convert.FromBase64String(
            "+FdXV1QCAACd54ZNDvB/0ABznNls+Qaz82YCgvGtHr1Fc7rjoQmSFgMF8Kt3Yqv6EhzDtiOcvSwsJyksoOmbF4nF9Z76vWkDTACA+VJ1pm9Ku3J9Qnln7JBD"
                + "NdseqQKwsztx/zbHFAivM//KXgt1BYS3b4Xqz+MIOYzEuXakxUxvBCSAd4BErJAk0FG/uPTE7fhdgd3mc6Lm/hpIT4/CK50wqP3MfMl6zPtYM1kwXYq9iju7"
                + "cCDhE+a4Ivfnsr24bRIHrEAiF/vq5fYBBneVA8HK8iA9FH5QWuYJPcGeFepBhU2GMJLy2lxJ+FveQx/3epNcrjzT0raAYeWSaEZ487DYv1gkT70+cHOpfJEl"
                + "fKIqAN6CF8s7SkkF1gZYHUZMkH7cYS/HDTQolwlYEg65Ts0UuYoDEyLIB6F6BIPhs7/73c5xTo2PVOuFuL8ekHCEG6eiZF76mf7Csmo+3RJ3v+b+mhN+jOFw"
                + "LLNYyGZ8Q4sRSTRAk6n7RIPD9tmbzlESv3x7HtB4l1qWcwFeFM534gOHNSZsrdtbw526bdJpWQxpAaqtiaYaBai9lWMYDESS8Er0NZe+Zv9jbY7I77MrYjRf"
                + "gMKlAfBTvMULTleDp5W9OzNNRmayF6qPE0M6cBXDobW17qR6M5HqrFM6ypw15ebjqi+YSsIlN5STUnKrW3DQ3ml+TVOP7i2AdK+6izyUKsmYgqxY3tK0l4I+"
                + "3DbHguNhpiLD/hXzo4pS+3dUMzonVZIL7aXegS+jzv0r5PoYG8h+mdjZKYhLLiCuhvMGzjrYsmzXR8Z7EXZI3OhT1ke5iT9DyRXg9s/CP4sGSAw4CJ9j8Ps0"
                + "T6AIqiqtEyaDKnjkVQewokav7k02pDjaTfOAyafRE8W+cG8fwoKXeIHdfh0Sit6Tq6F2i8qhhkxLWUuku/lm8yy6yNkLgn5S5zSwYGsszM2cIpluxj/DyzPE"
                + "/gR44fVTARWvKkrqUMQpbPWR6UynbkPsftZ59sUlowtqZDWIcX7IlQncYyjA6WF16na3W8uViCZ9abTytaGJ/AXOw0ur5VfVX5kbrLIt0yIz9FOJa0UJjHLl"
                + "E5mBmpK7U2COwtqAs2ugXi/mhlCm2TZKtedVx75FN7of2lujclfKDiq5SndG59y1IThcRmtlb7vqSdSkw1rAa9giLTjuUknW3ofFJRWE3zFeE1/umpAASBtq"
                + "1E7/QkRE9fRQHdXfAZsNKdjoNKx2nkxcENlTjhw0ZoGhDUgXoWKnNoa5ngshsumkqH369I9WZVv/K5dGVQkf0eMPUiqzJWFViDsvE7R/Xh1c+T8zPj0GcdIz"
                + "bDx8pZD59ewjlkUfVT3ZRxmScs9dsMbaNjuTDbi0aGsin9HzYygbibgrziv8g4bwfjppfInXxCThVfsB/Uj6NWfyPP5K5iw8xPl0xvMBdY7y9F3SnpavsLLs"
                + "JKZk806HPo3HzJgJUXKYiUmM53aS4ZuJAUzaazQn2OgjiXqbhEYZanWihoSuOKk9toz/KwEakn5DYNBjX0RYNCbwHPo5epgSzWXwURMvVetqaViXp/2gb/bd"
                + "pK2lOFQeQSULJdXWREUj6DERNA2XqO15bCjkCGqNaQ/NDTjEZivquGQvOLE0rFaBJEjofAxO7cTkF5PxF04IIgn6Yj/16xgREq4zo21TNvC9s6rGUNfK6qWm"
                + "QANeX/B53CncWmnOCNkwx01E5a1Aff4DvzifMzBhry1YEpaIaz6JNcdkBXLf//ZF+yA="
        );
    internal static byte[] MetadataWrapper =>
        Convert.FromBase64String(
            "+FdXV1QCAAANFYZNyPV/0ABNNYbJhhfwwUO1tUT3IxJrRcaYf9vnIV/8OfGDX6Y1Zjj5utifJ59R0+nEQM9Ackv6E0wnrDKNVqHmQnV1LmtCUf//6juAAA=="
        );
}
