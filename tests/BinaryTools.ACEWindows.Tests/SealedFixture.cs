namespace BinaryTools.ACEWindows.Tests;

internal static class SealedFixture
{
    // Synthetic SLCF properties encrypted with independent RC4 and ChaCha20 implementations.
    internal static byte[] Container =>
        Convert.FromBase64String(
            "gOxPS/QpGiTH0ImEWhH2iGNjS5m9udjyWmNjr5GaOwV849C6xvCylNmskAa0DNe/6p4tCzYgynoriJZA+QBkDLUDF5gNg0ZS69oZP1SpqADcjrlHxnOKce2i"
                + "YgMGUYd3rUrqUBueMtUhi64A6yK01F5LZyyVSq8GAvPcUdayDdirmBqNZCWn5G8cU5BxwjBXQiozze8w9aD/pfPVrQlFmX3pIohJuJ6/qutRm2vZMTmHWNuQ"
                + "7z+kjh0JAX47eZVD2RnhxSqqU3M2ye9+4Pw2ubr0n3Ra85lfQW5eA/AQWX1Gsvi2OIrbhVEI+Zelj0cpU7Ah2GnrTKAzkRnCIICzWT0YEJvqg1Qy1KLYEt4f"
                + "P7TK3d6SdsfmD0ezCiU4kn8nsdG8X8jwAcNpkyvWltt55V6TpNhxEzIOc3uHCrY/sn1NtCt8gZu/ZRE4fA+v2fi7FUy3VeZRy6cOufLR6rJH"
        );
}
