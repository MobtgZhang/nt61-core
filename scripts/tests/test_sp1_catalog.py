"""Production CAT/CI rejection tests with independently signed fixtures.

Requires rustc and Python cryptography. Keys/certificates are disposable test
material under build/, never a system trust store. Revocation responses in
these tests are synthetic; no CRL/OCSP completeness claim is made.
"""
import datetime as dt
import hashlib
import pathlib
import struct
import subprocess
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID as EKU, NameOID, ObjectIdentifier

ROOT = pathlib.Path(__file__).resolve().parents[2]
OUT = ROOT / 'build/sp1-catalog-tests'
UTC = dt.timezone.utc
PAST = dt.datetime(2010, 1, 1, tzinfo=UTC)
FUTURE = dt.datetime(2030, 1, 1, tzinfo=UTC)


def tlv(tag, data):
    size = len(data)
    length = bytes([size]) if size < 128 else (lambda b: bytes([128 + len(b)]) + b)(
        size.to_bytes((size.bit_length() + 7) // 8, 'big'))
    return bytes([tag]) + length + data


def seq(*items):
    return tlv(0x30, b''.join(items))


def integer(n):
    value = n.to_bytes(max(1, (n.bit_length() + 7) // 8), 'big')
    return tlv(2, (b'\0' if value[0] & 128 else b'') + value)


def oid(value):
    arcs = list(map(int, value.split('.')))
    data = bytes([40 * arcs[0] + arcs[1]])
    for n in arcs[2:]:
        encoded = bytes([n & 127])
        while n > 127:
            n >>= 7
            encoded = bytes([128 | (n & 127)]) + encoded
        data += encoded
    return tlv(6, data)


def algorithm(value):
    return seq(oid(value), tlv(5, b''))


def attribute(value, data):
    return seq(oid(value), tlv(0x31, data))


SHA256 = '2.16.840.1.101.3.4.2.1'
SHA1 = '1.3.14.3.2.26'
CTL = '1.3.6.1.4.1.311.10.1'
CONTENT = '1.2.840.113549.1.9.3'
DIGEST = '1.2.840.113549.1.9.4'
TIME = '1.2.840.113549.1.9.5'


def certificate(name, key, parent=None, parent_key=None, *, ca=False, path_len=None,
                eku=None, ku=True, before=PAST, after=FUTURE, critical=False, crl_sign=True):
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    issuer = parent.subject if parent else subject
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(before).not_valid_after(after)
               .add_extension(x509.BasicConstraints(ca, path_len), critical=True))
    if ku:
        builder = builder.add_extension(x509.KeyUsage(
            digital_signature=not ca, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=ca,
            crl_sign=ca and crl_sign, encipher_only=False, decipher_only=False), critical=True)
    if eku:
        builder = builder.add_extension(x509.ExtendedKeyUsage(eku), critical=False)
    if critical:
        builder = builder.add_extension(x509.UnrecognizedExtension(
            ObjectIdentifier('1.3.6.1.4.1.55555.1'), b'\x05\0'), critical=True)
    return builder.sign(parent_key or key, hashes.SHA256())


def der(cert):
    return cert.public_bytes(serialization.Encoding.DER)


def crl(issuer, key, *, revoked=None, before=dt.datetime(2020, 1, 1, tzinfo=UTC),
        after=FUTURE, extension=None):
    builder = (x509.CertificateRevocationListBuilder().issuer_name(issuer.subject)
               .last_update(before).next_update(after))
    if revoked:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder().serial_number(revoked.serial_number)
            .revocation_date(before-dt.timedelta(days=1)).build())
    if extension:
        builder = builder.add_extension(extension, critical=True)
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def pe_image():
    data = bytearray(1024)
    data[:2] = b'MZ'
    struct.pack_into('<I', data, 0x3c, 0x80)
    data[0x80:0x84] = b'PE\0\0'
    struct.pack_into('<HHIIIHH', data, 0x84, 0x8664, 1, 0, 0, 0, 240, 0x2022)
    opt = 0x98
    struct.pack_into('<H', data, opt, 0x20b)
    struct.pack_into('<I', data, opt+16, 0x1000)
    struct.pack_into('<Q', data, opt+24, 0x140000000)
    struct.pack_into('<II', data, opt+32, 0x1000, 0x200)
    struct.pack_into('<I', data, opt+56, 0x2000)
    struct.pack_into('<I', data, opt+60, 0x200)
    struct.pack_into('<H', data, opt+68, 1)
    struct.pack_into('<I', data, opt+108, 16)
    sec = opt+240
    data[sec:sec+5] = b'.text'
    struct.pack_into('<IIII', data, sec+8, 512, 0x1000, 512, 512)
    struct.pack_into('<I', data, sec+36, 0x60000020)
    data[512:] = bytes(range(256))*2
    return bytes(data)


def sip_digest(data, alg='sha256'):
    # Independent test fixture layout: checksum and security entry excluded.
    opt = 0x98
    return hashlib.new(alg, data[:opt+64] + data[opt+68:opt+144]
                       + data[opt+152:]).digest()


def make_catalog(signer, signer_key, certs, *, image=None, kind='pe', alg=SHA256,
                 timestamp=None, tsa=None, tsa_key=None, duplicate=False,
                 bad_signature=False, bad_counter=False, bad_content=False, raw_digest=False,
                 raw_files=()):
    image = pe_image() if image is None else image
    digest = sip_digest(image, 'sha1' if alg == SHA1 else 'sha256')
    if raw_digest:
        digest = hashlib.new('sha1' if alg == SHA1 else 'sha256', image).digest()
    def member(sip, algorithm_id, value):
        tag = (value.hex().upper() + '\0').encode('utf-16-le')
        indirect = seq(seq(oid(f'1.3.6.1.4.1.311.2.1.{sip}')), seq(algorithm(algorithm_id), tlv(4, value)))
        return seq(tlv(4, tag), tlv(0x31, attribute('1.3.6.1.4.1.311.2.1.4', indirect)))

    members = [member(15 if kind == 'pe' else 25, alg, digest)]
    members.extend(member(18, SHA256, hashlib.sha256(data).digest()) for data in raw_files)
    content_body = (seq(oid('1.3.6.1.4.1.311.12.1.1')) + tlv(4, b'TEST-CATALOG-ID0')
                    + tlv(0x17, b'200101000000Z')
                    + algorithm('1.3.6.1.4.1.311.12.1.2') + seq(*members))

    def sign(cert, key, content, counter=False):
        attrs = [attribute(DIGEST, tlv(4, hashlib.sha256(content).digest()))]
        if not counter:
            attrs.append(attribute(CONTENT, oid(CTL)))
        if duplicate:
            attrs.append(attrs[0])
        if counter:
            attrs.append(attribute(TIME, tlv(0x18, timestamp)))
        attrs_body = b''.join(sorted(attrs))
        signed = tlv(0x31, attrs_body)
        sig = key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
        # Independent library verifies the bytes presented to production RSA.
        key.public_key().verify(sig, signed, padding.PKCS1v15(), hashes.SHA256())
        if (bad_signature and not counter) or (bad_counter and counter):
            sig = sig[:-1] + bytes([sig[-1] ^ 1])
        result = (integer(1) + seq(cert.issuer.public_bytes(), integer(cert.serial_number))
                  + algorithm(SHA256) + tlv(0xa0, attrs_body)
                  + algorithm('1.2.840.113549.1.1.1') + tlv(4, sig))
        if timestamp and not counter:
            result += tlv(0xa1, attribute('1.2.840.113549.1.9.6', sign(tsa, tsa_key, sig, True)))
        return seq(result)

    signer_info = sign(signer, signer_key, content_body)
    if bad_content:
        content_body = content_body.replace(b'TEST-CATALOG-ID0', b'FAIL-CATALOG-ID0')
    sd = seq(integer(1), tlv(0x31, algorithm(SHA256)),
             seq(oid(CTL), tlv(0xa0, tlv(0x30, content_body))),
             tlv(0xa0, b''.join(sorted(der(c) for c in certs))), tlv(0x31, signer_info))
    return seq(oid('1.2.840.113549.1.7.2'), tlv(0xa0, sd))


class CatalogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        OUT.mkdir(parents=True, exist_ok=True)
        cls.probe = OUT / 'catalog-probe'
        package = OUT / 'libnt61_driver_package.rlib'
        boot_types = OUT / 'libnt61_boot_types.rlib'
        subprocess.run(['rustc', '--edition=2021', '--crate-type=rlib', '--crate-name=nt61_driver_package',
                        str(ROOT / 'crates/driver-package/src/lib.rs'), '-o', str(package)], check=True)
        subprocess.run(['rustc', '--edition=2021', '--crate-type=rlib', '--crate-name=nt61_boot_types',
                        str(ROOT / 'crates/boot-types/src/lib.rs'), '-o', str(boot_types)], check=True)
        subprocess.run(['rustc', '--edition=2021', '-O', str(ROOT / 'scripts/tests/catalog_probe.rs'),
                        '--extern', f'nt61_driver_package={package}',
                        '--extern', f'nt61_boot_types={boot_types}',
                        '-o', str(cls.probe)], check=True)
        cls.keys = [rsa.generate_private_key(65537, 1024) for _ in range(4)]
        cls.root_key, cls.ca_key, cls.sign_key, cls.tsa_key = cls.keys
        cls.root = certificate('Test Root', cls.root_key, ca=True, path_len=2)
        cls.ca = certificate('Test CA', cls.ca_key, cls.root, cls.root_key, ca=True, path_len=0)
        cls.signer = certificate('Test Signer', cls.sign_key, cls.ca, cls.ca_key, eku=[EKU.CODE_SIGNING])
        cls.tsa = certificate('Test TSA', cls.tsa_key, cls.ca, cls.ca_key, eku=[EKU.TIME_STAMPING])
        (OUT / 'root.der').write_bytes(der(cls.root))
        (OUT / 'test.exe').write_bytes(pe_image())

    def catalog(self, *, signer=None, ca=None, certs=None, **kwargs):
        signer = signer or self.signer
        ca = ca or self.ca
        certs = certs or [signer, ca, self.tsa]
        return make_catalog(signer, self.sign_key, certs, tsa=self.tsa, tsa_key=self.tsa_key, **kwargs)

    def run_probe(self, data, *, root='root.der', time='20260101000000Z', status='good',
                  image=None, integrity=False, expect=None, crls=None, package=None, resolved_package=None):
        path = OUT / 'case.cat'
        path.write_bytes(data)
        mode = ('resolved-package' if resolved_package is not None else
                'package' if package is not None else 'integrity' if integrity else 'auth')
        args = [str(self.probe), mode, str(path)]
        if not integrity:
            args += ['-' if root == '-' else str(OUT / root), time,
                     'crls' if crls is not None else status, 'strict']
            if image is not None:
                (OUT / 'case.exe').write_bytes(image)
                args += [str(OUT / 'case.exe')]
            elif crls is not None:
                args += ['-']
            for i, data in enumerate(crls or []):
                path = OUT / f'case-{i}.crl'
                path.write_bytes(data)
                args += [str(path)]
            for index, data in enumerate(package or []):
                path = OUT / f'package-{index}'
                path.write_bytes(data)
                args.append(str(path))
            if resolved_package is not None:
                args.append(str(resolved_package))
        result = subprocess.run(args, capture_output=True, text=True, timeout=20)
        if expect:
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn(expect, result.stdout)
        else:
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout

    def test_signed_catalog_and_pe_sha256(self):
        self.assertIn('image Sha256', self.run_probe(self.catalog(), image=pe_image()))

    def test_driver_package_checks_inf_image_and_raw_payload(self):
        inf = b'[Version]\r\nSignature="$Windows NT$"\r\n'
        resource = b'device data'
        catalog = self.catalog(raw_files=[inf, resource])
        self.assertIn('package validated', self.run_probe(catalog, package=[inf, pe_image(), resource]))
        self.run_probe(catalog, package=[inf + b'\n', pe_image(), resource], expect='Inf(MemberNotFound)')
        self.run_probe(catalog, package=[inf, pe_image(), b'changed'], expect='index: 1')
        wrong_sip = self.catalog(raw_files=[inf, resource, pe_image()], kind='cab')
        self.run_probe(wrong_sip, package=[inf, pe_image(), resource], expect='index: 0')

    def test_resolved_package_binds_dependency_files_and_the_service_image(self):
        version = b'''[Version]
Signature="$Windows NT$"
Class=Test
ClassGuid={4d36e967-e325-11ce-bfc1-08002be10318}
Provider=Test
DriverVer=11/19/2010,6.1.7601.17514
'''
        root = version + br'''CatalogFile=root.cat
[Manufacturer]
v=Models,NTamd64
[Models.NTamd64]
x=Install,ROOT\TEST
[Install.NT]
Include=base.inf
Needs=Base
CopyFiles=@resource.bin
[DestinationDirs]
DefaultDestDir=12
[Install.NT.Services]
AddService=test,2,Test.Service
[Test.Service]
ServiceType=1
StartType=3
ErrorControl=1
ServiceBinary=%12%\driver.sys
'''
        base = version + b'CatalogFile=base.cat\n[Base]\nCopyFiles=@driver.sys\n[DestinationDirs]\nDefaultDestDir=12\n'
        directory = OUT / 'resolved-package'
        directory.mkdir(exist_ok=True)
        resource = b'device data'
        root_cat = self.catalog(raw_files=[root, resource], kind='cab')
        base_cat = self.catalog(raw_files=[base])
        for name, data in [('root.inf', root), ('base.inf', base), ('base.cat', base_cat),
                           ('driver.sys', pe_image()), ('resource.bin', resource)]:
            (directory / name).write_bytes(data)
        self.assertIn('resolved package validated', self.run_probe(root_cat, resolved_package=directory))
        (directory / 'resource.bin').unlink()
        self.run_probe(root_cat, resolved_package=directory, expect='MissingPayload')
        (directory / 'resource.bin').write_bytes(resource)
        (directory / 'base.cat').write_bytes(self.catalog(raw_files=[base, pe_image()], kind='cab'))
        self.run_probe(root_cat, resolved_package=directory, expect='RejectedCatalog { inf: "base.inf"')
        (directory / 'base.cat').write_bytes(base_cat)
        changed_root = root.replace(b'%12%\\driver.sys', b'%12%\\other.sys')
        (directory / 'root.inf').write_bytes(changed_root)
        changed_cat = self.catalog(raw_files=[changed_root, resource], kind='cab')
        self.run_probe(changed_cat, resolved_package=directory, expect='UnresolvedDriverImage')
        (directory / 'root.inf').write_bytes(root)
        foreign = bytearray(pe_image())
        struct.pack_into('<H', foreign, 0x84, 0xaa64)
        (directory / 'driver.sys').write_bytes(foreign)
        (directory / 'base.cat').write_bytes(self.catalog(raw_files=[base], image=foreign))
        self.run_probe(root_cat, resolved_package=directory, expect='IncompatibleDriverImage')
        for entry_rva in (0, 0x300, 0x1200):
            bad_entry = bytearray(pe_image())
            struct.pack_into('<I', bad_entry, 0x98 + 16, entry_rva)
            (directory / 'driver.sys').write_bytes(bad_entry)
            (directory / 'base.cat').write_bytes(self.catalog(raw_files=[base], image=bad_entry))
            self.run_probe(root_cat, resolved_package=directory, expect='IncompatibleDriverImage')
        (directory / 'driver.sys').write_bytes(pe_image())
        (directory / 'base.cat').write_bytes(base_cat)
        collision = root.replace(b'CopyFiles=@resource.bin', b'CopyFiles=@resource.bin,Collision')
        collision += b'\n[Collision]\nDRIVER.SYS,alternate.sys\n'
        (directory / 'root.inf').write_bytes(collision)
        alternate = bytearray(pe_image())
        alternate[-1] ^= 1
        (directory / 'alternate.sys').write_bytes(alternate)
        self.run_probe(self.catalog(raw_files=[collision, resource], image=alternate),
                       resolved_package=directory, expect='ConflictingDestination')
        alias_collision = collision.replace(b'DefaultDestDir=12', b'DefaultDestDir=12\nCollision=11,dRiVeRs')
        (directory / 'root.inf').write_bytes(alias_collision)
        self.run_probe(self.catalog(raw_files=[alias_collision, resource], image=alternate),
                       resolved_package=directory, expect='ConflictingDestination')
        alias_binary = root.replace(b'%12%\\driver.sys', b'%10%\\system32\\DRIVERS\\driver.sys')
        (directory / 'root.inf').write_bytes(alias_binary)
        self.run_probe(self.catalog(raw_files=[alias_binary, resource], kind='cab'),
                       resolved_package=directory)
        # Both target files use the same authenticated input slice.
        duplicate_base = base.replace(b'CopyFiles=@driver.sys', b'CopyFiles=DriverCopies')
        duplicate_base += b'[DriverCopies]\ndriver.sys,driver.sys\nother.sys,driver.sys\n'
        (directory / 'base.inf').write_bytes(duplicate_base)
        (directory / 'base.cat').write_bytes(self.catalog(raw_files=[duplicate_base], image=pe_image()))
        duplicate_services = root.replace(b'AddService=test,2,Test.Service',
                                          b'AddService=test,2,Test.Service\nAddService=TEST,2,Other.Service')
        duplicate_services += root[root.index(b'[Test.Service]'):].replace(
            b'[Test.Service]', b'[Other.Service]').replace(b'driver.sys', b'other.sys')
        (directory / 'root.inf').write_bytes(duplicate_services)
        self.run_probe(self.catalog(raw_files=[duplicate_services, resource], kind='cab'),
                       resolved_package=directory, expect='ConflictingDriverImage')
        same_image = duplicate_services.replace(b'%12%\\other.sys', b'%11%\\drivers\\DRIVER.SYS')
        (directory / 'base.inf').write_bytes(base)
        (directory / 'base.cat').write_bytes(base_cat)
        (directory / 'root.inf').write_bytes(same_image)
        self.run_probe(self.catalog(raw_files=[same_image, resource], kind='cab'),
                       resolved_package=directory)
        original, duplicate = same_image.split(b'[Other.Service]')
        conflicting_service = original + b'[Other.Service]' + duplicate.replace(b'StartType=3', b'StartType=0')
        (directory / 'root.inf').write_bytes(conflicting_service)
        self.run_probe(self.catalog(raw_files=[conflicting_service, resource], kind='cab'),
                       resolved_package=directory, expect='ConflictingDriverService')
        (directory / 'base.inf').write_bytes(base)
        (directory / 'base.cat').write_bytes(base_cat)
        unknown = root.replace(b'DefaultDestDir=12', b'DefaultDestDir=4242')
        (directory / 'root.inf').write_bytes(unknown)
        self.run_probe(self.catalog(raw_files=[unknown, resource], kind='cab'),
                       resolved_package=directory, expect='UnsupportedDestination(4242)')

    def test_sp1_sha1_pe_member(self):
        self.assertIn('image Sha1', self.run_probe(self.catalog(alg=SHA1), image=pe_image()))

    def test_checksum_is_excluded_but_section_is_covered(self):
        changed = bytearray(pe_image())
        changed[0x98+64] ^= 1
        self.run_probe(self.catalog(), image=changed)
        changed[600] ^= 1
        self.run_probe(self.catalog(), image=changed, expect='MemberNotFound')

    def test_wrong_sip_kind_cannot_authorize_pe(self):
        self.run_probe(self.catalog(kind='cab'), image=pe_image(), expect='MemberNotFound')

    def test_raw_file_digest_cannot_authorize_pe(self):
        self.run_probe(self.catalog(raw_digest=True), image=pe_image(), expect='MemberNotFound')

    def test_terminal_certificate_table_is_excluded_and_checked(self):
        image = bytearray(pe_image())
        struct.pack_into('<II', image, 0x98+144, len(image), 8)
        image += struct.pack('<IHH', 8, 0x200, 2)
        self.run_probe(self.catalog(), image=image)
        image[-1] ^= 1  # Opaque signature bytes are excluded from SIP digest.
        self.run_probe(self.catalog(), image=image)
        image += b'\0'*8  # Certificate table must be terminal in this profile.
        self.run_probe(self.catalog(), image=image, expect='Image(Certificate)')

    def test_overlay_is_covered_and_sparse_sections_rejected(self):
        self.run_probe(self.catalog(), image=pe_image()+b'overlay', expect='MemberNotFound')
        image = bytearray(pe_image())
        struct.pack_into('<I', image, 0x98+240+20, 0x201)
        image += b'\0'
        self.run_probe(self.catalog(), image=image, expect='UnsupportedLayout')

    def test_malformed_pe_fails(self):
        self.run_probe(self.catalog(), image=b'not a PE', expect='Image(Header)')

    def test_unsigned_root_is_not_trusted(self):
        data = self.catalog(certs=[self.signer, self.ca, self.root, self.tsa])
        self.run_probe(data, root='-', expect='Untrusted')

    def test_unrelated_explicit_anchor_fails(self):
        other = certificate('Other Root', self.tsa_key, ca=True)
        (OUT / 'other.der').write_bytes(der(other))
        self.run_probe(self.catalog(), root='other.der', expect='Untrusted')

    def test_unknown_and_revoked_fail(self):
        for status, error in [('unknown', 'RevocationUnknown'), ('revoked', 'Revoked')]:
            with self.subTest(status=status):
                self.run_probe(self.catalog(), status=status, expect=error)

    def test_tampered_content_and_signature_fail(self):
        self.run_probe(self.catalog(bad_content=True), expect='ContentDigest')
        self.run_probe(self.catalog(bad_signature=True), expect='Signature')

    def test_duplicate_signed_attribute_fails(self):
        self.run_probe(self.catalog(duplicate=True), expect='Attributes')

    def test_certificate_count_is_bounded(self):
        self.run_probe(self.catalog(certs=[self.signer]*33), expect='Limit')

    def test_expired_and_not_yet_valid_signer_fail(self):
        old = certificate('Expired', self.sign_key, self.ca, self.ca_key,
                          eku=[EKU.CODE_SIGNING], after=dt.datetime(2021, 1, 1, tzinfo=UTC))
        self.run_probe(self.catalog(signer=old), expect='Expired')
        self.run_probe(self.catalog(), time='20090101000000Z', expect='Expired')

    def test_authenticated_timestamp_preserves_historical_signer(self):
        old = certificate('Expired', self.sign_key, self.ca, self.ca_key,
                          eku=[EKU.CODE_SIGNING], after=dt.datetime(2021, 1, 1, tzinfo=UTC))
        self.run_probe(self.catalog(signer=old, timestamp=b'20200101000000Z'), image=pe_image())

    def test_future_or_tampered_timestamp_fails(self):
        self.run_probe(self.catalog(timestamp=b'20270101000000Z'), expect='Timestamp')
        self.run_probe(self.catalog(timestamp=b'20200101000000Z', bad_counter=True), expect='Signature')

    def test_wrong_signer_and_timestamp_purpose_fail(self):
        wrong = certificate('Wrong purpose', self.sign_key, self.ca, self.ca_key, eku=[EKU.SERVER_AUTH])
        self.run_probe(self.catalog(signer=wrong), expect='Purpose')
        data = make_catalog(self.signer, self.sign_key, [self.signer, self.ca],
                            timestamp=b'20200101000000Z', tsa=self.signer, tsa_key=self.sign_key)
        self.run_probe(data, expect='Purpose')

    def test_unknown_critical_extension_fails(self):
        signer = certificate('Critical', self.sign_key, self.ca, self.ca_key,
                             eku=[EKU.CODE_SIGNING], critical=True)
        self.run_probe(self.catalog(signer=signer), expect='UnsupportedPolicy')

    def test_ca_must_be_authorized_to_sign(self):
        invalid = certificate('Test CA', self.ca_key, self.root, self.root_key,
                              ca=False, eku=[EKU.CODE_SIGNING])
        self.run_probe(self.catalog(ca=invalid), expect='Untrusted')

    def test_intermediate_path_length_constraint(self):
        constrained = certificate('Test Root', self.root_key, ca=True, path_len=0)
        (OUT / 'constrained.der').write_bytes(der(constrained))
        self.run_probe(self.catalog(), root='constrained.der', expect='Untrusted')

    def test_time_calendar_and_der_rejections(self):
        self.run_probe(self.catalog(), time='20260230000000Z', expect='Der')
        data = self.catalog()
        for invalid in (data[:-1], data+b'\0', b'\x30\x80'+data[4:]+b'\0\0', b'\x30\x81\x01\0'):
            with self.subTest(size=len(invalid)):
                self.run_probe(invalid, integrity=True, expect='Der')

    def test_verified_full_crls_authorize_chain(self):
        evidence = [crl(self.ca, self.ca_key), crl(self.root, self.root_key)]
        self.run_probe(self.catalog(), crls=evidence, image=pe_image())
        self.run_probe(self.catalog(timestamp=b'20210101000000Z'), crls=evidence)

    def test_actual_signed_revocation_denies_leaf_and_intermediate(self):
        evidence = [crl(self.ca, self.ca_key, revoked=self.signer), crl(self.root, self.root_key)]
        self.run_probe(self.catalog(), crls=evidence, expect='Revoked')
        evidence = [crl(self.ca, self.ca_key), crl(self.root, self.root_key, revoked=self.ca)]
        self.run_probe(self.catalog(), crls=evidence, expect='Revoked')

    def test_actual_signed_revocation_denies_timestamp(self):
        evidence = [crl(self.ca, self.ca_key, revoked=self.tsa), crl(self.root, self.root_key)]
        self.run_probe(self.catalog(timestamp=b'20210101000000Z'), crls=evidence, expect='Revoked')

    def test_revoked_status_precedes_other_good_lists(self):
        evidence = [crl(self.ca, self.ca_key), crl(self.ca, self.ca_key, revoked=self.signer),
                    crl(self.root, self.root_key)]
        self.run_probe(self.catalog(), crls=evidence, expect='Revoked')

    def test_crl_issuer_requires_crl_sign_usage(self):
        no_usage = certificate('Test CA', self.ca_key, self.root, self.root_key,
                               ca=True, path_len=0, crl_sign=False)
        evidence = [crl(no_usage, self.ca_key), crl(self.root, self.root_key)]
        self.run_probe(self.catalog(ca=no_usage), crls=evidence, expect='RevocationUnknown')

    def test_missing_expired_future_and_tampered_crls_are_unknown(self):
        root_crl = crl(self.root, self.root_key)
        stale = crl(self.ca, self.ca_key, after=dt.datetime(2025, 1, 1, tzinfo=UTC))
        future = crl(self.ca, self.ca_key, before=dt.datetime(2027, 1, 1, tzinfo=UTC))
        good = crl(self.ca, self.ca_key)
        bad = good[:-1] + bytes([good[-1]^1])
        wrong = crl(self.ca, self.tsa_key)
        for evidence in ([], [root_crl], [stale, root_crl], [future, root_crl],
                         [bad, root_crl], [wrong, root_crl]):
            with self.subTest(count=len(evidence)):
                self.run_probe(self.catalog(), crls=evidence, expect='RevocationUnknown')

    def test_scoped_or_delta_crl_cannot_grant_full_issuer_status(self):
        extensions = [x509.DeltaCRLIndicator(1), x509.IssuingDistributionPoint(
            full_name=[x509.UniformResourceIdentifier('https://test.invalid/subset.crl')],
            relative_name=None, only_contains_user_certs=False, only_contains_ca_certs=False,
            only_some_reasons=None, indirect_crl=False, only_contains_attribute_certs=False)]
        for extension in extensions:
            with self.subTest(extension=extension):
                evidence = [crl(self.ca, self.ca_key, extension=extension), crl(self.root, self.root_key)]
                self.run_probe(self.catalog(), crls=evidence, expect='UnsupportedPolicy')

    def test_rsa_strict_padding_and_representatives(self):
        key = self.sign_key.private_numbers()
        n, d = key.public_numbers.n, key.d
        size = (n.bit_length()+7)//8
        digest = hashlib.sha256(b'RSA verification vector').digest()
        info = bytes.fromhex('3031300d060960864801650304020105000420') + digest
        good = b'\0\x01' + b'\xff'*(size-len(info)-3) + b'\0' + info
        modulus = OUT / 'n.bin'
        digest_path = OUT / 'digest.bin'
        signature = OUT / 'signature.bin'
        modulus.write_bytes(n.to_bytes(size, 'big'))
        digest_path.write_bytes(digest)

        def verify(sig):
            signature.write_bytes(sig)
            result = subprocess.run([str(self.probe), 'rsa', str(modulus), str(digest_path),
                                     str(signature)], capture_output=True, text=True, check=True)
            return result.stdout.strip() == 'true'

        def sign_block(block):
            return pow(int.from_bytes(block, 'big'), d, n).to_bytes(size, 'big')

        self.assertTrue(verify(sign_block(good)))
        for bad in [b'\0\x02'+good[2:], good[:3]+b'\xfe'+good[4:],
                    good[:-1]+bytes([good[-1]^1]), b'\0\x01'+b'\xff'*7+b'\0'+info,
                    good[:-1], good+b'\0']:
            self.assertFalse(verify(sign_block(bad)))
        valid_sig = sign_block(good)
        representative = int.from_bytes(valid_sig, 'big') + n
        self.assertFalse(verify(representative.to_bytes((representative.bit_length()+7)//8, 'big')))
        for bad in (valid_sig[1:], b'\0'+valid_sig, n.to_bytes(size, 'big'), bytes(size)):
            self.assertFalse(verify(bad))


if __name__ == '__main__':
    unittest.main(verbosity=2)
