-- | Connection upgrade pipeline for the Switch.
--
-- Transforms a raw transport connection into a fully upgraded
-- (secure + multiplexed) Connection by executing a 4-step pipeline:
--   1. multistream-select: negotiate security protocol (Noise or TLS 1.3)
--   2. secure handshake: encrypted channel + remote PeerId
--   3. negotiate Yamux via TLS ALPN or multistream-select
--      (skipped if the Noise handshake inlines the muxer negotiation (see: https://github.com/libp2p/specs/connections/inlined-muxer-negotiation.md))
--   4. Yamux session init: multiplexed streams
--
-- Implements the connection upgrading pipeline.
module LibP2P.Switch.Upgrade
  ( -- * Streaming handshake
    performStreamHandshake
  , performStreamHandshakeWithPrologue
    -- * Encrypted StreamIO
  , noiseSessionToStreamIO
  , noiseSessionToManagedStreamIO
    -- * Yamux → MuxerSession adapter
  , yamuxToMuxerSession
    -- * Full upgrade pipeline
  , upgradeAs
  , upgradeAsWithConfig
  , upgradeWithSwitchConfig
  , upgradeAsWithSecurityProtocols
  , upgradeOutbound
  , upgradeInbound
    -- * Helpers (exported for testing)
  , readExact
  , readFramedMessage
  , writeFramedMessage
  ) where

import Control.Concurrent.Async (async, cancel, race, waitCatch)
import Control.Concurrent.STM (STM, atomically, isEmptyTQueue, newTVarIO, retry)
import Control.Exception (SomeException, catch, finally, mask, mask_, onException, throwIO)
import Control.Monad (unless, join)
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.IORef (IORef, newIORef, readIORef, writeIORef)
import Data.Word (Word8)
import Data.Text (unpack)
import LibP2P.Core.Binary (readWord16BE)
import LibP2P.Crypto.Key (KeyPair (..))
import LibP2P.Crypto.PeerId (PeerId, fromPublicKey)
import LibP2P.Yamux.Frame (maxStreamWindowSize)
import LibP2P.PNet (protectConnection)
import LibP2P.Yamux.Session
  ( closeSession
  , keepaliveLoop
  , newManagedSessionWithConfig
  , recvLoop
  , sendLoop
  )
import qualified LibP2P.Yamux.Session as Yamux
import LibP2P.Yamux.Stream (streamReadRetained)
import qualified LibP2P.Yamux.Stream as YS
import LibP2P.Yamux.Types
  ( SessionRole (..)
  , YamuxConfig
  , YamuxSession (ysessSendCh)
  , YamuxStream (ysMemoryAccount)
  , defaultYamuxConfig
  )
import LibP2P.MultistreamSelect.Negotiation
  ( NegotiationResult (..)
  , ProtocolId
  , StreamIO (..)
  , negotiateInitiator
  , negotiateResponder
  , readExactBounded
  )
import LibP2P.Noise.Framing (chunkPlaintext, encodeFrame)
import LibP2P.Noise.Handshake
  ( HandshakeResult (..)
  , getRemoteNoiseStaticKey
  , initHandshakeInitiator
  , initHandshakeInitiatorWithPrologue
  , initHandshakeResponder
  , initHandshakeResponderWithPrologue
  , readHandshakeMsg
  , writeHandshakeMsg
  )
import LibP2P.Noise.Handshake.Payload
  ( decodeNoisePayload
  , encodeNoisePayload
  , buildHandshakePayload
  , verifyStaticKey
  )
import LibP2P.Noise.Session
  ( NoiseSession
  , decryptMessage
  , encryptMessage
  , mkNoiseSession
  )
import LibP2P.Security.TLS
  ( TLSHandshakeResult (..)
  , TLSRole (..)
  , libp2pALPN
  , performTLSHandshake
  , tlsProtocolId
  , yamuxProtocolId
  )
import LibP2P.Switch.ResourceManager
  ( MemoryAccount (..)
  , ResourceError
  , ResourceManager
  , ResourceScope
  , releaseConnection
  , reserveConnection
  , reserveStream
  , scopeMemoryAccount
  , unlimitedMemoryAccount
  )
import LibP2P.Switch.Types
  ( ConnState (..)
  , Connection (..)
  , Direction (..)
  , MuxerSession (..)
  , SwitchConfig (..)
  , defaultSwitchConfig
  )
import LibP2P.Transport
  ( ConnectionEndpoint (..)
  , NativeMuxer (..)
  , RawConnection (..)
  )
import System.Timeout (timeout)
import qualified LibP2P.Crypto.Protobuf as Proto
import qualified LibP2P.Noise.Handshake as HS
import qualified LibP2P.Noise.Handshake.Payload as NP
import qualified Data.List.NonEmpty as NE
import Data.List.NonEmpty (NonEmpty)

-- | Read exactly n bytes from a StreamIO.
--
-- Exception-style wrapper over 'readExactBounded' for the Noise frame
-- reader and the yamux read callback, which expect failures as
-- exceptions. Defence in depth against remote memory exhaustion: the
-- request size is bounded by maxStreamWindowSize (callers must validate
-- lengths against flow control before reading).
readExact :: StreamIO -> Int -> IO ByteString
readExact stream n =
  either fail pure
    =<< readExactBounded stream (fromIntegral maxStreamWindowSize) n

-- | Read a 2-byte-BE-length-prefixed Noise frame from a StreamIO.
readFramedMessage :: StreamIO -> IO ByteString
readFramedMessage stream = do
  lenBytes <- readExact stream 2
  let len = fromIntegral (readWord16BE lenBytes) :: Int
  if len == 0
    then pure BS.empty
    else readExact stream len

-- | Write a 2-byte-BE-length-prefixed Noise frame to a StreamIO.
-- Fails (instead of truncating the length prefix) if the message exceeds
-- the 65535-byte Noise message cap.
writeFramedMessage :: StreamIO -> ByteString -> IO ()
writeFramedMessage stream msg =
  either fail (streamWrite stream) (encodeFrame msg)

-- | Perform a Noise XX handshake over a StreamIO using framed messages.
-- Returns (NoiseSession, HandshakeResult) with the remote PeerId and
-- the result of the inlined muxer negotiation (if any).
performStreamHandshake
  :: KeyPair -> Maybe NP.NoiseExtensions -> Direction -> StreamIO
  -> IO (NoiseSession, HandshakeResult)
performStreamHandshake identityKP exts dir =
  performStreamHandshakeWithPrologue identityKP BS.empty exts dir

-- | Perform Noise XX with a transport-binding prologue.
performStreamHandshakeWithPrologue
  :: KeyPair -> ByteString -> Maybe NP.NoiseExtensions -> Direction -> StreamIO
  -> IO (NoiseSession, HandshakeResult)
performStreamHandshakeWithPrologue identityKP prologue exts dir stream =
  case dir of
    Outbound -> performInitiatorHandshake identityKP prologue exts stream
    Inbound  -> performResponderHandshake identityKP prologue exts stream

-- | Initiator (dialer) side of the Noise XX handshake.
--
-- Message flow:
--   1. Initiator → Responder: e (empty payload)
--   2. Responder → Initiator: e, ee, s, es (responder identity payload,
--      optionally carrying the responder's inlined muxer list)
--   3. Initiator → Responder: s, se (initiator identity payload,
--      optionally carrying the initiator's inlined muxer list)
performInitiatorHandshake
  :: KeyPair -> ByteString -> Maybe NP.NoiseExtensions -> StreamIO
  -> IO (NoiseSession, HandshakeResult)
performInitiatorHandshake identityKP prologue initiatorExts stream = do
  (hsState0, noiseStaticPub) <-
    if BS.null prologue
      then initHandshakeInitiator identityKP
      else initHandshakeInitiatorWithPrologue identityKP prologue

  -- Message 1: → (empty payload)
  (msg1, hsState1) <- either (fail . ("initiator msg1 write: " <>)) pure $
    writeHandshakeMsg hsState0 BS.empty
  writeFramedMessage stream msg1

  -- Message 2: ← (responder's identity payload, possibly with muxers)
  msg2 <- readFramedMessage stream
  (payload2, hsState2) <- either (fail . ("initiator msg2 read: " <>)) pure $
    readHandshakeMsg hsState1 msg2

  -- Decode responder's identity
  remoteNP <- either (fail . ("initiator decode payload: " <>) . show) pure $
    decodeNoisePayload payload2
  remotePubKey <- either (fail . ("initiator decode pubkey: " <>)) pure $
    Proto.decodePublicKey (NP.npIdentityKey remoteNP)
  let remotePeerId = fromPublicKey remotePubKey

  -- Verify identity_sig: binds identity key to Noise static key
  case getRemoteNoiseStaticKey hsState2 of
    Nothing -> fail "performInitiatorHandshake: remote Noise static key unavailable after msg2"
    Just remoteNoisePub ->
      unless (verifyStaticKey remotePubKey remoteNoisePub (NP.npIdentitySig remoteNP)) $
        fail "performInitiatorHandshake: identity signature verification failed"

  -- Inlined muxer negotiation (initiator prefers its own order)
  let initiatorMuxers = join $ fmap NP.nExtStreamMuxers initiatorExts
      responderMuxers = NP.getStreamMuxers remoteNP
      negotiatedMuxer = matchMuxers initiatorMuxers responderMuxers

  case negotiatedMuxer of
    HS.NoOverlap -> fail "performInitiatorHandshake: both peers supply non-overlapping muxer lists"
    HS.Selected _ -> pure ()
    HS.Fallback -> pure ()

  -- Message 3: → (initiator's identity payload, possibly with muxers)
  identPayload <- either (fail . ("initiator payload build: " <>)) pure $
    encodeNoisePayload <$> buildHandshakePayload identityKP noiseStaticPub initiatorExts
  (msg3, hsStateFinal) <- either (fail . ("initiator msg3 write: " <>)) pure $
    writeHandshakeMsg hsState2 identPayload
  writeFramedMessage stream msg3

  let noiseSession = mkNoiseSession (HS.hsNoiseState hsStateFinal)
  pure (noiseSession, HandshakeResult remotePeerId remotePubKey negotiatedMuxer)

-- | Iterates the initiator's muxer list and checks if each muxer is
-- supported by the responder. The chosen muxer prioritizes the
-- initiator's preference.
matchMuxers
  :: Maybe (NonEmpty ProtocolId)
  -> Maybe (NonEmpty ProtocolId)
  -> HS.InlinedNegotiationResult
matchMuxers Nothing Nothing = HS.Fallback
matchMuxers Nothing (Just _) = HS.Fallback
matchMuxers (Just _) Nothing = HS.Fallback
matchMuxers (Just initMuxers) (Just respMuxers) =
  matchMuxers' (NE.toList initMuxers) respMuxers
  where
    matchMuxers' :: [ProtocolId] -> NonEmpty ProtocolId -> HS.InlinedNegotiationResult
    matchMuxers' [] _ = HS.NoOverlap
    matchMuxers' (m:ms) muxers
      | m `elem` muxers = HS.Selected m
      | otherwise = matchMuxers' ms muxers

-- | Responder (listener) side of the Noise XX handshake.
performResponderHandshake
  :: KeyPair -> ByteString -> Maybe NP.NoiseExtensions -> StreamIO
  -> IO (NoiseSession, HandshakeResult)
performResponderHandshake identityKP prologue responderExts stream = do
  (hsState0, noiseStaticPub) <-
    if BS.null prologue
      then initHandshakeResponder identityKP
      else initHandshakeResponderWithPrologue identityKP prologue

  -- Message 1: ← (empty payload)
  msg1 <- readFramedMessage stream
  (_payload1, hsState1) <- either (fail . ("responder msg1 read: " <>)) pure $
    readHandshakeMsg hsState0 msg1

  -- Message 2: → (responder's identity payload, possibly with muxers)
  identPayload <- either (fail . ("responder payload build: " <>)) pure $
    encodeNoisePayload <$> buildHandshakePayload identityKP noiseStaticPub responderExts
  (msg2, hsState2) <- either (fail . ("responder msg2 write: " <>)) pure $
    writeHandshakeMsg hsState1 identPayload
  writeFramedMessage stream msg2

  -- Message 3: ← (initiator's identity payload, possibly with muxers)
  msg3 <- readFramedMessage stream
  (payload3, hsStateFinal) <- either (fail . ("responder msg3 read: " <>)) pure $
    readHandshakeMsg hsState2 msg3

  -- Decode initiator's identity
  remoteNP <- either (fail . ("responder decode payload: " <>) . show) pure $
    decodeNoisePayload payload3
  remotePubKey <- either (fail . ("responder decode pubkey: " <>)) pure $
    Proto.decodePublicKey (NP.npIdentityKey remoteNP)
  let remotePeerId = fromPublicKey remotePubKey

  -- Verify identity_sig: binds identity key to Noise static key
  case getRemoteNoiseStaticKey hsStateFinal of
    Nothing -> fail "performResponderHandshake: remote Noise static key unavailable after msg3"
    Just remoteNoisePub ->
      unless (verifyStaticKey remotePubKey remoteNoisePub (NP.npIdentitySig remoteNP)) $
        fail "performResponderHandshake: identity signature verification failed"

  -- Inlined muxer negotiation (responder respects initiator's order)
  let initiatorMuxers = NP.getStreamMuxers remoteNP
      responderMuxers = join $ fmap NP.nExtStreamMuxers responderExts
      negotiatedMuxer = matchMuxers initiatorMuxers responderMuxers

  case negotiatedMuxer of
    HS.NoOverlap -> fail "performResponderHandshake: both peers supply non-overlapping muxer lists"
    HS.Selected _ -> pure ()
    HS.Fallback -> pure ()

  let noiseSession = mkNoiseSession (HS.hsNoiseState hsStateFinal)
  pure (noiseSession, HandshakeResult remotePeerId remotePubKey negotiatedMuxer)

-- | Create an encrypted StreamIO from a NoiseSession and raw StreamIO.
--
-- Uses separate IORefs for send/recv session state (each direction's
-- CipherState is independent in Noise). A read buffer (IORef ByteString)
-- bridges Noise's message-boundary decryption with StreamIO's byte-level reads.
noiseSessionToStreamIO
  :: IORef NoiseSession    -- ^ Send session state
  -> IORef NoiseSession    -- ^ Recv session state
  -> IORef ByteString      -- ^ Read buffer (decrypted but unconsumed bytes)
  -> StreamIO              -- ^ Raw (unencrypted) StreamIO
  -> StreamIO
noiseSessionToStreamIO sendRef recvRef bufRef =
  noiseSessionToManagedStreamIO unlimitedMemoryAccount sendRef recvRef bufRef

-- | Account decrypted bytes while they remain in the Noise read buffer.
noiseSessionToManagedStreamIO
  :: MemoryAccount
  -> IORef NoiseSession
  -> IORef NoiseSession
  -> IORef ByteString
  -> StreamIO
  -> StreamIO
noiseSessionToManagedStreamIO account sendRef recvRef bufRef rawIO = StreamIO
  { streamWrite = encryptAndWrite account sendRef rawIO
  , streamReadByte = decryptAndReadByte account recvRef bufRef rawIO
  , streamReadChunk = decryptAndReadChunk account recvRef bufRef rawIO
  , streamClose = pure ()
  }

-- | Encrypt plaintext and write as framed Noise messages.
-- A Noise message is capped at 65535 bytes, so plaintext is split into
-- chunks of at most 65519 bytes (65535 minus the 16-byte AEAD tag) and
-- each chunk is encrypted and framed as its own Noise transport message.
encryptAndWrite
  :: MemoryAccount -> IORef NoiseSession -> StreamIO -> ByteString -> IO ()
encryptAndWrite account sendRef rawIO plaintext =
  mapM_ encryptChunk (chunkPlaintext plaintext)
  where
    encryptChunk chunk = mask $ \restore -> do
      let cipherBytes = BS.length chunk + 16
      reserveMemory account cipherBytes
      restore (encryptAndSend chunk) `finally` releaseMemory account cipherBytes

    encryptAndSend chunk = do
      sess <- readIORef sendRef
      case encryptMessage sess chunk of
        Left err -> fail $ "encryptAndWrite: " <> err
        Right (ct, sess') -> do
          writeIORef sendRef sess'
          writeFramedMessage rawIO ct

-- | Read Noise frames from the raw stream until one decrypts to a
-- non-empty plaintext, and return that plaintext. A transport message
-- with an empty plaintext (a frame carrying only the AEAD tag) is
-- legal — some implementations send it as a keepalive — and a
-- zero-length frame carries no Noise message at all; both yield zero
-- application bytes, so reading continues at the next frame.
nextPlaintext
  :: MemoryAccount
  -> IORef NoiseSession
  -> IORef ByteString
  -> StreamIO
  -> IO ByteString
nextPlaintext account recvRef bufRef rawIO = do
  lenBytes <- readExact rawIO 2
  let cipherBytes = fromIntegral (readWord16BE lenBytes)
  if cipherBytes == 0
    then nextPlaintext account recvRef bufRef rawIO
    else readAndDecrypt cipherBytes
  where
    readAndDecrypt cipherBytes = mask $ \restore -> do
      reserveMemory account cipherBytes
      ct <- restore (readExact rawIO cipherBytes)
        `onException` releaseMemory account cipherBytes
      result <- decryptPayload ct
        `onException` releaseMemory account cipherBytes
      releaseMemory account cipherBytes
      case result of
        Nothing -> nextPlaintext account recvRef bufRef rawIO
        Just pt -> writeIORef bufRef pt >> pure pt

    decryptPayload ct = do
      sess <- readIORef recvRef
      case decryptMessage sess ct of
        Left err -> fail $ "nextPlaintext: decrypt failed: " <> err
        Right (pt, sess') -> do
          writeIORef recvRef sess'
          if BS.null pt
            then pure Nothing
            else reserveMemory account (BS.length pt) >> pure (Just pt)

reserveMemory :: MemoryAccount -> Int -> IO ()
reserveMemory account bytes = do
  reserved <- atomically $ maReserve account bytes
  either throwIO pure reserved

releaseMemory :: MemoryAccount -> Int -> IO ()
releaseMemory account bytes = atomically $ maRelease account bytes

-- | Read and decrypt a byte from the Noise channel: pop the buffer if
-- it has bytes, otherwise decrypt the next frame and buffer the rest.
decryptAndReadByte
  :: MemoryAccount -> IORef NoiseSession -> IORef ByteString -> StreamIO
  -> IO Word8
decryptAndReadByte account recvRef bufRef rawIO = do
  buf <- readIORef bufRef
  bs <- if BS.null buf
    then nextPlaintext account recvRef bufRef rawIO
    else pure buf
  BS.head <$> consumeAccountedBuffer account bufRef 1 bs

-- | Chunk-level read from the Noise channel: hand back up to @n@ bytes
-- of the buffered plaintext (a decrypted frame is already a chunk),
-- decrypting the next frame only when the buffer is empty. Bytes
-- beyond @n@ stay buffered for the next read.
decryptAndReadChunk
  :: MemoryAccount -> IORef NoiseSession -> IORef ByteString -> StreamIO
  -> Int -> IO ByteString
decryptAndReadChunk account recvRef bufRef rawIO n = do
  buf <- readIORef bufRef
  bs <- if BS.null buf
    then nextPlaintext account recvRef bufRef rawIO
    else pure buf
  consumeAccountedBuffer account bufRef n bs

consumeAccountedBuffer
  :: MemoryAccount -> IORef ByteString -> Int -> ByteString -> IO ByteString
consumeAccountedBuffer account bufRef n bs = mask_ $ do
  let (front, rest) = BS.splitAt n bs
  writeIORef bufRef rest
  releaseMemory account (BS.length front)
  pure front

-- | Bounded window given to the send loop to flush the GoAway frame
-- before the transport is closed underneath it.
goAwayFlushTimeoutUs :: Int
goAwayFlushTimeoutUs = 200000

-- | Wrap a YamuxSession as a MuxerSession.
-- Starts sendLoop, recvLoop and keepaliveLoop as background threads.
yamuxToMuxerSession :: YamuxSession -> IO () -> IO MuxerSession
yamuxToMuxerSession yamuxSess closeTransport = do
  sendLoopA <- async (sendLoop yamuxSess)
  recvLoopA <- async (recvLoop yamuxSess)
  keepaliveA <- async $ do
    result <- keepaliveLoop yamuxSess
    case result of
      Left _ -> cancel recvLoopA
      Right () -> pure ()
  pure MuxerSession
    { muxOpenStream = \account -> do
        result <- Yamux.openStreamWithAccount yamuxSess account
        case result of
          Right stream -> yamuxStreamToStreamIO account stream
          Left err -> fail $ "muxOpenStream: " <> show err
    , muxAcceptStream = do
        result <- race (waitCatch recvLoopA) (Yamux.acceptStream yamuxSess)
        case result of
          Left _ -> fail "muxAcceptStream: session terminated"
          Right (Right stream) ->
            yamuxStreamToStreamIO (ysMemoryAccount stream) stream
          Right (Left err) -> fail $ "muxAcceptStream: " <> show err
    , muxClose = do
        closeSession yamuxSess
        _ <- timeout goAwayFlushTimeoutUs $ atomically $ do
          empty <- isEmptyTQueue (ysessSendCh yamuxSess)
          unless empty retry
        cancel keepaliveA
        cancel sendLoopA
        cancel recvLoopA
        closeTransport `catch` \(_ :: SomeException) -> pure ()
    }

-- | Convert a YamuxStream to StreamIO with a read buffer.
yamuxStreamToStreamIO :: MemoryAccount -> YamuxStream -> IO StreamIO
yamuxStreamToStreamIO account yamuxStream = do
  readBuf <- newIORef BS.empty
  let readChunk n = mask_ $ do
        buffered <- readIORef readBuf
        chunk <- if BS.null buffered
          then nextRetainedChunk
          else pure buffered
        let (front, rest) = BS.splitAt n chunk
        writeIORef readBuf rest
        releaseMemory account (BS.length front)
        pure front
      nextRetainedChunk = do
        result <- streamReadRetained yamuxStream
        case result of
          Left err -> fail $ "yamuxStreamRead: " <> show err
          Right chunk
            | BS.null chunk -> fail "yamuxStreamRead: empty chunk"
            | otherwise -> pure chunk
      releaseBuffered = mask_ $ do
        buffered <- readIORef readBuf
        writeIORef readBuf BS.empty
        releaseMemory account (BS.length buffered)
  pure StreamIO
    { streamWrite = \bs -> do
        result <- YS.streamWrite yamuxStream bs
        case result of
          Right () -> pure ()
          Left err -> fail $ "yamuxStreamWrite: " <> show err
    , streamReadByte = BS.head <$> readChunk 1
    , streamReadChunk = readChunk
    , streamClose = do
        _ <- YS.streamClose yamuxStream
        releaseBuffered
    }

-- | Upgrade a raw connection, taking every role from the direction.
--
-- Byte streams negotiate Noise or TLS 1.3, then Yamux. TLS can inline
-- Yamux negotiation through ALPN; Noise can inline it through early
-- data in the handshake payload. Legacy peers use a second
-- multistream-select exchange. The direction determines every protocol role.
upgradeAs :: ResourceManager -> Direction -> KeyPair -> RawConnection -> IO Connection
upgradeAs = upgradeAsWithConfig defaultYamuxConfig

-- | Like 'upgradeAs', with an explicit Yamux configuration.
upgradeAsWithConfig
  :: YamuxConfig
  -> ResourceManager
  -> Direction
  -> KeyPair
  -> RawConnection
  -> IO Connection
upgradeAsWithConfig yamuxConfig rm =
  upgradeAsWithOptions yamuxConfig rm (scSecurityProtocols defaultSwitchConfig)

-- | Upgrade with the settings carried by a 'SwitchConfig', first joining
-- its private network if it has one.
upgradeWithSwitchConfig
  :: SwitchConfig
  -> ResourceManager
  -> Direction
  -> KeyPair
  -> RawConnection
  -> IO Connection
upgradeWithSwitchConfig config rm dir identityKP rawConn = do
  protected <- maybe pure protectConnection (scPrivateNetwork config) rawConn
  upgradeAsWithOptions
    (scYamuxConfig config)
    rm
    (scSecurityProtocols config)
    dir
    identityKP
    protected

-- | Upgrade with an explicit security preference list.
upgradeAsWithSecurityProtocols
  :: ResourceManager
  -> [ProtocolId]
  -> Direction
  -> KeyPair
  -> RawConnection
  -> IO Connection
upgradeAsWithSecurityProtocols rm =
  upgradeAsWithOptions defaultYamuxConfig rm

upgradeAsWithOptions
  :: YamuxConfig
  -> ResourceManager
  -> [ProtocolId]
  -> Direction
  -> KeyPair
  -> RawConnection
  -> IO Connection
upgradeAsWithOptions yamuxConfig rm securityProtocols dir identityKP rawConn =
  case rcEndpoint rawConn of
    ByteStreamEndpoint rawIO ->
      upgradeByteStream yamuxConfig rm securityProtocols dir identityKP rawConn rawIO
    NativeMuxerEndpoint native -> nativeToConnection rm dir rawConn native

data MuxerNegotiation
  = NegotiateMuxer
  | InlinedMuxer ProtocolId

-- | Muxers this implementation advertises for inlined Noise negotiation.
supportedMuxers :: NonEmpty ProtocolId
supportedMuxers = NE.fromList [yamuxProtocolId]

-- | Noise extensions advertised in the handshake payload.
noiseExtensions :: Maybe NP.NoiseExtensions
noiseExtensions = Just $ NP.NoiseExtensions [] $ Just supportedMuxers

upgradeByteStream
  :: YamuxConfig
  -> ResourceManager
  -> [ProtocolId]
  -> Direction
  -> KeyPair
  -> RawConnection
  -> StreamIO
  -> IO Connection
upgradeByteStream yamuxConfig rm securityProtocols dir identityKP rawConn rawIO = do
  let isServer = dir == Inbound
      negotiate = if isServer then negotiateResponder else negotiateInitiator
      role = if isServer then "upgradeInbound" else "upgradeOutbound"
  secResult <- negotiate rawIO securityProtocols
  case secResult of
    Accepted "/noise" ->
      upgradeNoiseChannel yamuxConfig rm dir identityKP rawConn rawIO negotiate role
    Accepted protocol
      | protocol == tlsProtocolId ->
          upgradeTLSChannel yamuxConfig rm dir identityKP rawConn rawIO negotiate role
      | otherwise -> fail (role <> ": unsupported security protocol")
    NoProtocol -> fail (role <> ": security protocol negotiation failed")

upgradeNoiseChannel
  :: YamuxConfig
  -> ResourceManager
  -> Direction
  -> KeyPair
  -> RawConnection
  -> StreamIO
  -> (StreamIO -> [ProtocolId] -> IO NegotiationResult)
  -> String
  -> IO Connection
upgradeNoiseChannel yamuxConfig rm dir identityKP rawConn rawIO negotiate role = do
  (noiseSess, HandshakeResult remotePeerId _remotePK negotiatedMuxer) <-
    performStreamHandshake identityKP noiseExtensions dir rawIO
  connScope <- acquireConnectionScope rm remotePeerId dir
  sendRef <- newIORef noiseSess
  recvRef <- newIORef noiseSess
  bufRef <- newIORef BS.empty
  let encryptedIO = noiseSessionToManagedStreamIO
        (scopeMemoryAccount rm connScope) sendRef recvRef bufRef rawIO
      muxerNegotiation = case negotiatedMuxer of
        HS.Selected protocol -> InlinedMuxer protocol
        HS.Fallback           -> NegotiateMuxer
        HS.NoOverlap ->
          error $ role <> ": non-overlapping muxer list should have failed at handshake"
  finishSecureUpgrade yamuxConfig rm dir rawConn connScope remotePeerId "/noise"
    encryptedIO (pure ()) muxerNegotiation negotiate role
    `onException` atomically (releaseConnection rm connScope)

upgradeTLSChannel
  :: YamuxConfig
  -> ResourceManager
  -> Direction
  -> KeyPair
  -> RawConnection
  -> StreamIO
  -> (StreamIO -> [ProtocolId] -> IO NegotiationResult)
  -> String
  -> IO Connection
upgradeTLSChannel yamuxConfig rm dir identityKP rawConn rawIO negotiate role = do
  tlsResult <- performTLSHandshake identityKP tlsRole rawIO
  muxerNegotiation <- either fail pure (tlsMuxerNegotiation tlsResult)
  let remotePeerId = tlsRemotePeerId tlsResult
      closeTLS = tlsClose tlsResult
  connScope <- acquireConnectionScope rm remotePeerId dir
    `onException` closeTLS
  finishSecureUpgrade yamuxConfig rm dir rawConn connScope remotePeerId tlsProtocolId
    (tlsStream tlsResult) closeTLS muxerNegotiation negotiate role
    `onException` (closeTLS `finally` atomically (releaseConnection rm connScope))
  where
    tlsRole = if dir == Inbound then TLSServer else TLSClient

tlsMuxerNegotiation :: TLSHandshakeResult -> Either String MuxerNegotiation
tlsMuxerNegotiation result = case tlsNegotiatedALPN result of
  Just protocol
    | protocol == yamuxProtocolId -> Right (InlinedMuxer yamuxProtocolId)
    | protocol == libp2pALPN -> Right NegotiateMuxer
    | otherwise -> Left "TLS handshake selected an unsupported ALPN protocol"
  Nothing -> Left "TLS handshake did not negotiate ALPN"

finishSecureUpgrade
  :: YamuxConfig
  -> ResourceManager
  -> Direction
  -> RawConnection
  -> ResourceScope
  -> PeerId
  -> ProtocolId
  -> StreamIO
  -> IO ()
  -> MuxerNegotiation
  -> (StreamIO -> [ProtocolId] -> IO NegotiationResult)
  -> String
  -> IO Connection
finishSecureUpgrade yamuxConfig rm dir rawConn connScope remotePeerId securityProtocol
    encryptedIO closeSecurity muxerNegotiation negotiate role = do
  muxerProtocol <- resolveMuxer encryptedIO muxerNegotiation negotiate role
  let connectionMemory = scopeMemoryAccount rm connScope
      closeOwnedTransport = closeSecurity `finally`
        (rcClose rawConn `finally` atomically (releaseConnection rm connScope))
  yamuxSess <- newManagedSessionWithConfig yamuxConfig
    (if dir == Inbound then RoleServer else RoleClient)
    connectionMemory
    (newStreamMemoryAccount rm connScope Inbound)
    (newStreamMemoryAccount rm connScope Outbound)
    (streamWrite encryptedIO)
    (readExact encryptedIO)
  muxer <- yamuxToMuxerSession yamuxSess closeOwnedTransport
  stateVar <- newTVarIO ConnOpen
  pure Connection
    { connPeerId = remotePeerId
    , connDirection = dir
    , connLocalAddr = rcLocalAddr rawConn
    , connRemoteAddr = rcRemoteAddr rawConn
    , connSecurity = securityProtocol
    , connMuxer = muxerProtocol
    , connSession = muxer
    , connState = stateVar
    , connResourceScope = connScope
    , connRelayLimit = rcRelayLimit rawConn
    }

resolveMuxer
  :: StreamIO
  -> MuxerNegotiation
  -> (StreamIO -> [ProtocolId] -> IO NegotiationResult)
  -> String
  -> IO ProtocolId
resolveMuxer _ (InlinedMuxer protocol) _ _ = pure protocol
resolveMuxer encryptedIO NegotiateMuxer negotiate role = do
  muxResult <- negotiate encryptedIO [yamuxProtocolId]
  case muxResult of
    Accepted protocol -> pure protocol
    NoProtocol -> fail (role <> ": /yamux/1.0.0 negotiation failed")

nativeToConnection
  :: ResourceManager -> Direction -> RawConnection -> NativeMuxer
  -> IO Connection
nativeToConnection rm dir rawConn native = do
  connScope <- acquireConnectionScope rm (nativePeerId native) dir
  stateVar <- newTVarIO ConnOpen
  let closeOwnedMuxer = nativeClose native
        `finally` atomically (releaseConnection rm connScope)
      muxer = MuxerSession
        { muxOpenStream = \account ->
            openNativeStream account (nativeOpenStream native)
        , muxAcceptStream = reserveAndOpenNativeStream
            rm connScope Inbound (nativeAcceptStream native)
        , muxClose = closeOwnedMuxer
        }
  pure Connection
    { connPeerId = nativePeerId native
    , connDirection = dir
    , connLocalAddr = rcLocalAddr rawConn
    , connRemoteAddr = rcRemoteAddr rawConn
    , connSecurity = nativeSecurity native
    , connMuxer = nativeMuxerProtocol native
    , connSession = muxer
    , connState = stateVar
    , connResourceScope = connScope
    , connRelayLimit = rcRelayLimit rawConn
    }

openNativeStream :: MemoryAccount -> IO StreamIO -> IO StreamIO
openNativeStream account open = do
  stream <- open `onException` atomically (maClose account)
  pure stream
    { streamClose = streamClose stream `finally` atomically (maClose account)
    }

reserveAndOpenNativeStream
  :: ResourceManager -> ResourceScope -> Direction -> IO StreamIO
  -> IO StreamIO
reserveAndOpenNativeStream rm connection direction open = do
  streamScope <- atomically (reserveStream rm connection direction)
    >>= either throwIO pure
  openNativeStream (scopeMemoryAccount rm streamScope) open

newStreamMemoryAccount
  :: ResourceManager -> ResourceScope -> Direction
  -> STM (Either ResourceError MemoryAccount)
newStreamMemoryAccount rm connection direction = do
  reserved <- reserveStream rm connection direction
  pure $ scopeMemoryAccount rm <$> reserved

acquireConnectionScope
  :: ResourceManager -> PeerId -> Direction -> IO ResourceScope
acquireConnectionScope rm pid direction =
  atomically (reserveConnection rm pid direction) >>= either throwIO pure

-- | Upgrade an outbound (dialer) raw connection.
upgradeOutbound :: ResourceManager -> KeyPair -> RawConnection -> IO Connection
upgradeOutbound rm = upgradeAs rm Outbound

-- | Upgrade an inbound (listener) raw connection.
upgradeInbound :: ResourceManager -> KeyPair -> RawConnection -> IO Connection
upgradeInbound rm = upgradeAs rm Inbound