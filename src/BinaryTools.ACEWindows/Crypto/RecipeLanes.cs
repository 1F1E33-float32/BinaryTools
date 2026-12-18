using BinaryTools.IO;

namespace BinaryTools.ACEWindows;

internal static class RecipeLanes
{
    private enum CheckOp
    {
        Xor,
        And,
        Add,
        Sub,
    }

    // Native import lane checks and DWORD transforms at 0x1812FE6D2.
    private static readonly (int Left, CheckOp Operation, int Right, int Expected)[] Checks =
    [
        (0x20c, CheckOp.Xor, 0x18c, 0x064),
        (0x18c, CheckOp.And, 0x120, 0x074),
        (0x17c, CheckOp.And, 0x0fc, 0x39c),
        (0x264, CheckOp.Add, 0x120, 0x14c),
        (0x378, CheckOp.Xor, 0x0b8, 0x13c),
        (0x1e0, CheckOp.Sub, 0x3c8, 0x1b0),
        (0x354, CheckOp.Add, 0x224, 0x01c),
        (0x308, CheckOp.Add, 0x1b8, 0x2a0),
        (0x2c4, CheckOp.And, 0x22c, 0x210),
        (0x1f4, CheckOp.Sub, 0x22c, 0x1f0),
        (0x0a8, CheckOp.Sub, 0x338, 0x2b0),
        (0x1c4, CheckOp.Add, 0x090, 0x230),
        (0x0c0, CheckOp.Xor, 0x070, 0x060),
        (0x1e8, CheckOp.And, 0x0b8, 0x0a0),
        (0x224, CheckOp.Sub, 0x078, 0x2f4),
        (0x3b0, CheckOp.Xor, 0x334, 0x260),
        (0x3a4, CheckOp.Sub, 0x09c, 0x148),
        (0x32c, CheckOp.Xor, 0x280, 0x104),
        (0x348, CheckOp.Add, 0x08c, 0x2e8),
        (0x3b8, CheckOp.And, 0x318, 0x1c0),
        (0x170, CheckOp.Add, 0x10c, 0x3e8),
        (0x3b8, CheckOp.Add, 0x04c, 0x254),
        (0x0cc, CheckOp.Sub, 0x054, 0x000),
        (0x090, CheckOp.Sub, 0x248, 0x138),
        (0x0dc, CheckOp.And, 0x078, 0x0c4),
        (0x2c4, CheckOp.And, 0x070, 0x284),
        (0x3c8, CheckOp.Xor, 0x290, 0x208),
        (0x1fc, CheckOp.Add, 0x09c, 0x28c),
        (0x0e0, CheckOp.Xor, 0x0c0, 0x2b4),
        (0x2e4, CheckOp.Sub, 0x3a4, 0x1ec),
        (0x36c, CheckOp.Xor, 0x0dc, 0x1d4),
        (0x358, CheckOp.Add, 0x1f4, 0x00c),
        (0x320, CheckOp.Add, 0x0e4, 0x1bc),
        (0x350, CheckOp.And, 0x0cc, 0x0d0),
        (0x1f8, CheckOp.And, 0x134, 0x220),
        (0x348, CheckOp.Sub, 0x0a8, 0x384),
        (0x30c, CheckOp.Add, 0x248, 0x02c),
        (0x318, CheckOp.Add, 0x10c, 0x198),
        (0x290, CheckOp.Sub, 0x1b8, 0x204),
        (0x2d4, CheckOp.Xor, 0x1fc, 0x27c),
        (0x3f8, CheckOp.Xor, 0x0fc, 0x34c),
        (0x20c, CheckOp.And, 0x0e4, 0x3a0),
        (0x338, CheckOp.Sub, 0x2e4, 0x194),
        (0x3b0, CheckOp.Xor, 0x32c, 0x084),
        (0x344, CheckOp.Add, 0x0d4, 0x294),
        (0x280, CheckOp.Xor, 0x23c, 0x2d8),
        (0x1e8, CheckOp.Add, 0x08c, 0x21c),
        (0x3dc, CheckOp.And, 0x350, 0x118),
        (0x0e0, CheckOp.Sub, 0x3bc, 0x0c8),
        (0x308, CheckOp.And, 0x1c4, 0x258),
        (0x334, CheckOp.And, 0x170, 0x180),
        (0x054, CheckOp.Add, 0x04c, 0x108),
        (0x2bc, CheckOp.Xor, 0x1e0, 0x3e4),
        (0x354, CheckOp.And, 0x344, 0x2d0),
        (0x30c, CheckOp.And, 0x1f8, 0x164),
        (0x3a8, CheckOp.And, 0x36c, 0x270),
        (0x3bc, CheckOp.Xor, 0x358, 0x068),
        (0x320, CheckOp.Sub, 0x378, 0x1cc),
        (0x3dc, CheckOp.And, 0x23c, 0x048),
        (0x3f8, CheckOp.And, 0x134, 0x2a4),
        (0x3a8, CheckOp.Sub, 0x0b0, 0x0f0),
        (0x2d4, CheckOp.Add, 0x2bc, 0x3ec),
        (0x0d4, CheckOp.And, 0x0b0, 0x0ec),
        (0x264, CheckOp.Xor, 0x17c, 0x340),
    ];

    internal static uint Word(BinaryData data, int index)
    {
        long start = (index / 64) * 0x400L;
        uint Read(int offset) => data.ReadUInt32(start + offset);
        unchecked
        {
            return (index % 64) switch
            {
                0 => (Read(0x18c) ^ 0xd5c31f79U) - (0x0a9099e4U) ^ 0xd091bb5cU,
                1 => ((Read(0x120) ^ 0xa1e24bbaU) + (0x3895afe1U) ^ 0xe9d30005U) + (0x07f84821U),
                2 => (Read(0x0fc) - (0x3039cd1aU) ^ 0x474ba8c4U) - (0x73e959dbU) ^ 0x18f86863U,
                3 => ((Read(0x264) ^ 0xf702ef59U) - (0x00e7e91cU) ^ 0xf51f2ae7U) - (0x01d287f0U),
                4 => ((Read(0x378) ^ 0xfb2a0137U) - (0x07873b4dU) ^ 0xb9d09511U) + (0x285954a1U),
                5 => ((Read(0x1e0) ^ 0xccdf2e5cU) - (0x33af55a7U) ^ 0x7c419418U) - (0x1c1fe652U),
                6 => Read(0x354) - (0x1cca797aU) ^ 0x4e935860U,
                7 => ((Read(0x1b8) ^ 0xf5a14babU) + (0x1f1f2b53U) ^ 0xcace1969U) + (0x5c3877f9U),
                8 => (Read(0x22c) - (0x5c7dc380U) ^ 0xc5616a35U) + (0x582160b4U),
                9 => Read(0x1f4) + (0x523e69a5U) ^ 0x77371607U,
                10 => Read(0x0a8) - (0x7989c8eeU) ^ 0xc25da2f3U,
                11 => Read(0x1c4) - (0x2bd2e412U) ^ 0xe742fb8dU,
                12 => ((Read(0x070) ^ 0x51097330U) - (0x08263282U) ^ 0xcc1a8959U) + (0x4b409059U),
                13 => ((Read(0x0b8) ^ 0x18dda0c9U) - (0x262c5564U) ^ 0x0bd1e364U) - (0x20a8813eU),
                14 => ((Read(0x224) ^ 0x200bfa47U) - (0x4e1fb61fU) ^ 0xd268409aU) + (0x2d31de37U),
                15 => ((Read(0x334) ^ 0x08d17554U) - (0x7d973e48U) ^ 0xf341c081U) + (0x3c7ae112U),
                16 => ((Read(0x3a4) ^ 0x35d0430cU) + (0x61add0abU) ^ 0x203ac303U) + (0x70518ce6U),
                17 => ((Read(0x32c) ^ 0x2fd6e208U) - (0x095436bfU) ^ 0xcb92388eU) + (0x0d1c8509U),
                18 => (Read(0x08c) - (0x7cd15133U) ^ 0x7211efeaU) + (0x753ec6fcU) ^ 0x7d61330bU,
                19 => ((Read(0x3b8) ^ 0xc1332568U) + (0x14418cb9U) ^ 0xb598eef6U) + (0x34be0e68U),
                20 => Read(0x10c) - (0x00b8b573U) ^ 0x5c04f5e2U,
                21 => ((Read(0x04c) ^ 0x1e76a1c5U) - (0x5b255ff0U) ^ 0x29a0ec27U) + (0x4a0f4f94U),
                22 => (Read(0x0cc) ^ 0x92e195f8U) + (0x442ec989U) ^ 0x7f94c950U,
                23 => (Read(0x090) ^ 0x394bbd52U) - (0x64b8b22bU) ^ 0xe0732c88U,
                24 => ((Read(0x078) ^ 0xd2229f23U) + (0x414de9c5U) ^ 0xd23d2d63U) + (0x3facf642U),
                25 => (Read(0x2c4) + (0x1bedc3aaU) ^ 0x69a48341U) - (0x4d094ed9U) ^ 0xf0a8b109U,
                26 => Read(0x3c8) - (0x2876763cU) ^ 0xed3bddffU,
                27 => (Read(0x09c) - (0x41ec0f84U) ^ 0x1cd3a3c8U) + (0x3cff2ee5U),
                28 => (Read(0x0c0) - (0x551b54a4U) ^ 0x4118a30aU) - (0x02f03f96U) ^ 0xd7393ee6U,
                29 => (Read(0x2e4) + (0x121bc76bU) ^ 0x03774cdaU) + (0x3e57a703U) ^ 0x4cc1c54aU,
                30 => ((Read(0x0dc) ^ 0xd9352f6aU) + (0x325410e1U) ^ 0xe8490ddcU) + (0x59988939U),
                31 => ((Read(0x358) ^ 0x79297527U) - (0x389a28e1U) ^ 0x9db51a85U) + (0x0b83f7e3U),
                32 => Read(0x0e4) + (0x34d6c9f6U) ^ 0x9ffa9a87U,
                33 => ((Read(0x350) ^ 0xeacd3439U) - (0x44674d81U) ^ 0x8cbaafb3U) - (0x67ce9d58U),
                34 => (Read(0x1f8) ^ 0x646f1d40U) - (0x6fe08b48U) ^ 0x492cbef1U,
                35 => (Read(0x348) + (0x6ea33dadU) ^ 0x3543f2bcU) + (0x6164e623U) ^ 0x8fc23a81U,
                36 => (Read(0x248) - (0x5a4ea31eU) ^ 0x6ab5994eU) - (0x136b2fddU),
                37 => ((Read(0x318) ^ 0xef1b52e6U) - (0x5b396fbaU) ^ 0xc77780f0U) - (0x683cb1beU),
                38 => ((Read(0x290) ^ 0x6518b459U) - (0x6e61929cU) ^ 0x278946b0U) + (0x2141888bU),
                39 => (Read(0x1fc) - (0x564dab75U) ^ 0xba19b463U) + (0x030c0399U) ^ 0x6325d30eU,
                40 => (Read(0x3f8) - (0x6fa56696U) ^ 0x262610f3U) - (0x2984c787U),
                41 => ((Read(0x20c) ^ 0x2a67f49fU) + (0x61301610U) ^ 0x874df295U) - (0x232785b8U),
                42 => (Read(0x338) ^ 0x5718a361U) + (0x43dbc0caU) ^ 0x9a1b7d08U,
                43 => (Read(0x3b0) ^ 0xbf86dcd7U) - (0x67c2bccaU) ^ 0x87a3b97cU,
                44 => (Read(0x0d4) + (0x1661524dU) ^ 0x1575515dU) - (0x478dbd93U) ^ 0x7356b1bbU,
                45 => (Read(0x280) ^ 0x27023ee8U) - (0x78bb2db4U) ^ 0x8168599cU,
                46 => ((Read(0x1e8) ^ 0x8bed7368U) + (0x762f30baU) ^ 0x7664b5a7U) - (0x2c97423eU),
                47 => ((Read(0x3dc) ^ 0x71535cf8U) + (0x2542b33cU) ^ 0x14034fbbU) - (0x7294e430U),
                48 => ((Read(0x0e0) ^ 0xfadc6788U) + (0x09c10c2eU) ^ 0x7fa09780U) - (0x1b4d989dU),
                49 => ((Read(0x308) ^ 0xd13ac8b8U) - (0x05e331d6U) ^ 0xc660883fU) - (0x08c904faU),
                50 => ((Read(0x170) ^ 0x58a2c06cU) + (0x159d967eU) ^ 0xadf500adU) + (0x219d3943U),
                51 => (Read(0x054) + (0x332eb65cU) ^ 0x0b8905b4U) + (0x4286ddf1U) ^ 0xdb1aa208U,
                52 => ((Read(0x2bc) ^ 0x220c0724U) - (0x16dfcc98U) ^ 0xbffc21b1U) - (0x6e7122f0U),
                53 => ((Read(0x344) ^ 0x25420afcU) + (0x1869325bU) ^ 0x43889687U) + (0x048404a2U),
                54 => (Read(0x30c) - (0x13dac708U) ^ 0x13dec24bU) - (0x22d56381U),
                55 => ((Read(0x36c) ^ 0x251bc1f6U) - (0x0212714eU) ^ 0x8cc3a36cU) + (0x5f63bd73U),
                56 => ((Read(0x3bc) ^ 0x704c7830U) - (0x60c0feb3U) ^ 0x88afd714U) + (0x259fc0b8U),
                57 => (Read(0x320) ^ 0x66dce437U) + (0x59479f7fU) ^ 0x3315c9dcU,
                58 => (Read(0x23c) ^ 0x0a5c5094U) - (0x00992fbdU) ^ 0x13728d90U,
                59 => (Read(0x134) - (0x3d6d8755U) ^ 0xae2c38bbU) - (0x40c1b904U),
                60 => (Read(0x3a8) + (0x2d3206a5U) ^ 0xf7e413e3U) - (0x6ad203b6U),
                61 => ((Read(0x2d4) ^ 0x7da944f1U) + (0x0c4613a1U) ^ 0xf1dd92d7U) - (0x4d448df1U),
                62 => (Read(0x0b0) + (0x1cbdfaecU) ^ 0xdd3385cdU) - (0x7d3fa930U),
                63 => (Read(0x17c) ^ 0x1c77c8a0U) - (0x670b3ef8U) ^ 0x5805de29U,

                _ => throw new InvalidOperationException("Invalid ACE recipe lane."),
            };
        }
    }

    internal static void Validate(BinaryData data, int words, CancellationToken token)
    {
        for (int i = 0; i < words; i++)
        {
            token.ThrowIfCancellationRequested();
            long start = (i / 64) * 0x400L;
            (int left, CheckOp operation, int right, int expected) = Checks[i % 64];
            uint a = data.ReadUInt32(start + left);
            uint b = data.ReadUInt32(start + right);
            uint value = operation switch
            {
                CheckOp.Xor => a ^ b,
                CheckOp.And => a & b,
                CheckOp.Add => unchecked(a + b),
                CheckOp.Sub => unchecked(a - b),
                _ => throw new InvalidOperationException("Invalid ACE lane operation."),
            };
            if (value != data.ReadUInt32(start + expected))
            {
                throw new InvalidDataException($"ACE recipe block {i / 64}, lane {i % 64}, failed its integrity check.");
            }
        }
    }
}
