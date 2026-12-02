import copy
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('repair', Path(__file__).with_name('repair.py'))
repair = importlib.util.module_from_spec(spec)
spec.loader.exec_module(repair)


class RepairTests(unittest.TestCase):
    def test_mount_order_is_not_configuration_drift(self):
        a = {'Mounts': [{'Destination': '/b'}, {'Destination': '/a'}], 'Image': 'pinned'}
        b = {'Mounts': list(reversed(a['Mounts'])), 'Image': 'pinned'}
        self.assertEqual(repair.stable_inspect(a), repair.stable_inspect(b))
        b['Image'] = 'changed'
        self.assertNotEqual(repair.stable_inspect(a), repair.stable_inspect(b))

    def test_only_transport_service_gets_dns(self):
        before = ('services:\n  node-agent:\n    image: original\n'
                  '  transport-bundle-runner:\n    image: pinned\n'
                  '  topology-agent:\n    image: other\n')
        after = repair.compose_dns(before)
        self.assertEqual(after, before.replace('  transport-bundle-runner:\n',
            '  transport-bundle-runner:\n    dns:\n      - 1.1.1.1\n      - 1.0.0.1\n'))
        self.assertEqual(repair.compose_dns(after), after)

    def test_existing_dns_is_preserved_for_model_validation(self):
        text = 'services:\n  transport-bundle-runner:\n    dns:\n      - 9.9.9.9\n'
        self.assertEqual(repair.compose_dns(text), text)

    def test_refuse_missing_service(self):
        with self.assertRaises(ValueError):
            repair.compose_dns('services:\n  node-agent:\n    image: untouched\n')

    def test_refuse_other_containers_paths_or_stopped_runtime(self):
        value = {'Id': 'a' * 64, 'Name': '/' + repair.CONTAINER,
                 'ResolvConfPath': '/var/lib/docker/containers/' + 'a' * 64 + '/resolv.conf',
                 'State': {'Running': True}, 'HostConfig': {'NetworkMode': 'host'}}
        self.assertEqual(str(repair.resolver_path(value)), value['ResolvConfPath'])
        for field, replacement in [('Id', '../host'), ('Name', '/unrelated'),
                                   ('ResolvConfPath', '/etc/resolv.conf'),
                                   ('State', {'Running': False}),
                                   ('HostConfig', {'NetworkMode': 'bridge'})]:
            changed = copy.deepcopy(value)
            changed[field] = replacement
            with self.assertRaises(ValueError):
                repair.resolver_path(changed)


if __name__ == '__main__':
    unittest.main()
