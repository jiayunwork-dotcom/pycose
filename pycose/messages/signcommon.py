import abc
from typing import Optional, Type, TYPE_CHECKING

from pycose import headers
from pycose.keys.okp import OKPKey
from pycose.exceptions import CoseException
from pycose.keys.ec2 import EC2Key
from pycose.keys.rsa import RSAKey
from pycose.keys.keyops import VerifyOp, SignOp
from pycose.messages.cosemessage import CoseMessage

if TYPE_CHECKING:
    from pycose.keys.keyops import KEYOPS
    from pycose.algorithms import CoseAlg


class SignCommon(CoseMessage, metaclass=abc.ABCMeta):
    @property
    def signature(self):
        raise NotImplementedError

    def _create_sig_structure(self, detached_payload: Optional[bytes] = None) -> bytes:
        raise NotImplementedError

    def _key_verification(self, alg: Type['CoseAlg'], ops: Type['KEYOPS']):

        if self.key is None:
            raise CoseException("Key cannot be None")

        if isinstance(self.key, EC2Key):
            self.key.verify(EC2Key, alg, [ops])
        elif isinstance(self.key, OKPKey):
            self.key.verify(OKPKey, alg, [ops])
        elif isinstance(self.key, RSAKey):
            self.key.verify(RSAKey, alg, [ops])
        else:
            raise CoseException('Wrong key type')

    def verify_signature(self, detached_payload: Optional[bytes] = None, *args, **kwargs) -> bool:
        """
        Verifies the signature of a received COSE message.

        :returns: True for a valid signature or False for an invalid signature
        """

        lock = getattr(self, '_lock', None)
        if lock is not None:
            lock.acquire()
        try:
            # a detached CoseSignature cannot build or verify its signature structure
            if getattr(self, '_parent', True) is None:
                raise CoseException("Signature is not attached to a SignMessage")

            alg = self.get_attr(headers.Algorithm)

            self._key_verification(alg, VerifyOp)

            return alg.verify(key=self.key,
                              data=self._create_sig_structure(detached_payload),
                              signature=self.signature)
        finally:
            if lock is not None:
                lock.release()

    def compute_signature(self, detached_payload: Optional[bytes] = None, *args, **kwargs) -> bytes:
        """
        Computes the signature over a COSE message.

        :returns: the signature
        """

        lock = getattr(self, '_lock', None)
        if lock is not None:
            lock.acquire()
        try:
            # a detached CoseSignature cannot build or compute its signature structure
            if getattr(self, '_parent', True) is None:
                raise CoseException("Signature is not attached to a SignMessage")

            alg = self.get_attr(headers.Algorithm)

            self._key_verification(alg, SignOp)

            return alg.sign(key=self.key, data=self._create_sig_structure(detached_payload))
        finally:
            if lock is not None:
                lock.release()
