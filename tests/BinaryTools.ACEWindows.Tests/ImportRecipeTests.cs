using BinaryTools.ACEWindows;
using BinaryTools.IO;
using Xunit;

namespace BinaryTools.ACEWindows.Tests;

public sealed class ImportRecipeTests
{
    [Fact]
    public void RestoresIta2SlotPermutationBeforeCountingModuleRuns()
    {
        IatShape iat = new([(0x1000, 0), (0x1008, 3), (0x1020, 0)], 2);
        uint[] words =
        [
            0,
            0,
            0,
            0x32415449,
            0x10002,
            1,
            2,
            3,
            4,
            2,
            3,
            0x1020,
            0x1000,
            0x1008,
            0x1020,
            0x2222,
            0,
            0x6666,
            0x80,
            0x7777,
            0x3333,
            12,
            0x1000,
            0x4444,
            0,
            0x8888,
            0x90,
            0x9999,
            0x5555,
            14,
            0x1008,
            0x4444,
            3,
            0,
            0x90,
            0,
            0x5555,
            14,
        ];
        IReadOnlyList<ImportRecord> records = ImportRecipeReader.DecodeIta2Fields(words, iat, default);
        Assert.Equal(iat.Slots, records.Select(r => (r.Slot, r.Ordinal)));
        Assert.Equal(0x999900008888UL, records[0].NameHash);
        Assert.Equal(0x555500004444UL, records[0].ModuleHash);
        foreach (int at in new[] { 3, 4, 9, 10, 11, 14, 16, 28 })
        {
            uint[] changed = (uint[])words.Clone();
            changed[at] ^= 1;
            Assert.Throws<InvalidDataException>(() => ImportRecipeReader.DecodeIta2Fields(changed, iat, default));
        }
    }

    [Fact]
    public void FindsRecipeOutsideTheEntrySection()
    {
        byte[] image = PeFixture.Create(protectedCode: true);
        byte[] recipe = PeFixture.RecipeWrapper;
        Array.Clear(image, 0xb00, recipe.Length);
        PeFixture.U32(image, 0xa8, 0x1000);
        recipe.CopyTo(image, 0xb00);
        PeImage pe = new(BinaryData.FromBytes(image), default);
        IReadOnlyList<ImportRecord> records = ImportRecipeReader.FindRecipe(pe, ImportRecipeReader.Walk(pe, default), default);
        Assert.Equal(32, records.Count);
        Assert.Equal(0x2000U, records[0].Slot);
    }
}
