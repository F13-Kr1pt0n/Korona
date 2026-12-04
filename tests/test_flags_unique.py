from korona.spec.flags_contract import FLAGS


def test_flag_names_unique():
    names = [spec.name for spec in FLAGS.values()]
    assert len(names) == len(set(names)), "Duplicate flag names found"
