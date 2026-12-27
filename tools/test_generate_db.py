import unittest

import generate_db as gen

ID = "00000000-0000-0000-0000-000000000001"
OTHER_ID = "00000000-0000-0000-0000-000000000002"


def record(samples, category="vulnerable driver", ident=ID, tags=("a.sys",)):
    return {
        "Id": ident,
        "Category": category,
        "Verified": "TRUE",
        "Tags": list(tags),
        "KnownVulnerableSamples": samples,
    }


class BuildTest(unittest.TestCase):
    def test_collects_every_strong_hash_of_a_sample(self):
        sample = {
            "SHA256": "AA" * 32,
            "SHA1": "BB" * 20,
            "Authentihash": {"SHA256": "cc" * 32, "SHA1": "dd" * 20},
        }

        database = gen.build([record([sample])])

        self.assertEqual(database.tables["file_sha256"], {"aa" * 32: 0})
        self.assertEqual(database.tables["file_sha1"], {"bb" * 20: 0})
        self.assertEqual(database.tables["authentihash_sha256"], {"cc" * 32: 0})
        self.assertEqual(database.tables["authentihash_sha1"], {"dd" * 20: 0})
        self.assertEqual(database.skipped_samples, 0)

    def test_counts_samples_that_have_only_md5(self):
        database = gen.build([record([{"MD5": "a" * 32, "SHA256": ""}])])

        self.assertEqual(database.skipped_samples, 1)

    def test_a_shared_hash_keeps_the_malicious_record(self):
        sample = {"SHA256": "aa" * 32}
        records = [
            record([sample]),
            record([sample], category="malicious", ident=OTHER_ID),
        ]

        database = gen.build(records)

        index = database.tables["file_sha256"]["aa" * 32]
        self.assertEqual(database.records[index].category, "malicious")

    def test_rejects_data_it_does_not_understand(self):
        bad = [
            [record([{"SHA256": "zz" * 32}])],
            [record([], category="something new")],
            [record([], ident='"; system("x");')],
            {"not": "a list"},
        ]
        for data in bad:
            with self.subTest(data=data), self.assertRaises(gen.DataError):
                gen.build(data)


class RenderTest(unittest.TestCase):
    def test_names_cannot_break_out_of_the_string_literal(self):
        data = [record([{"SHA256": "aa" * 32}], tags=('a"\\\n}; evil.sys',))]

        source = gen.render(gen.build(data), "0" * 64)

        self.assertIn('"a???}; evil.sys"', source)
        self.assertNotIn('a"', source)

    def test_output_does_not_depend_on_input_order(self):
        first = record([{"SHA256": "bb" * 32}])
        second = record([{"SHA256": "aa" * 32}], ident=OTHER_ID)

        self.assertEqual(
            gen.render(gen.build([first, second]), "0" * 64),
            gen.render(gen.build([second, first]), "0" * 64),
        )


if __name__ == "__main__":
    unittest.main()
