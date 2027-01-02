# Request generation echo architecture

> **Status: NORMATIVE** · Scope: copying a request's `generation` into its response · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
>
> How the phone copies a request's top-level `generation` into its response. The desktop half is in go-xkms.

## Summary

A desktop may put a top-level `generation` member, a uint64, in each JSON-RPC
request. The phone never computes with it. It copies the value verbatim into
the response so the desktop can match the answer to the request generation it
sent. A request without a `generation` gets a response without one.

The value is read from the message text by `readGeneration`, not from a parsed
`JSONObject`, because Android's org.json turns an integer literal above
`Long.MAX_VALUE` into a `Double` and rounds it. It is stored as a `ULong` and
written back as a `Long` when it fits, otherwise as a `BigInteger`, so the
digits round-trip exactly up to `18446744073709551615`.

Method handlers do not apply the echo. The code that routes a request does:
`RequestHandler.handleRequest` for every method the shared handler serves,
`StreamPairingSession.routeTransportMethod` for the USB-only store families,
and each place where a transport builds an answer itself. An answer to a
message whose generation cannot be read carries none; see
[Errors and refusals](#errors-and-refusals).

## Components

Paths are relative to `app/src/main/kotlin/com/automatethethings/xkey/`.

| Component | File | Role |
|-----------|------|------|
| `Request.generation`, `Request.fromJson` | `protocol/Messages.kt` | `generation: ULong?`; `fromJson` fills it from `readGeneration(json)` |
| `Response.generation`, `Response.success` / `Response.error` | same file | Optional `generation` argument; `toJsonString` writes it only when non-null. The transports import `Response` as `ProtocolResponse` |
| `readGeneration`, `GENERATION_KEY` | same file | Walks the top-level members with a `JSONTokener` and returns the `generation` literal if it matches `0` or `[1-9][0-9]*` and fits a `ULong`; otherwise null |
| `RequestHandler.handleRequest` / `handleRawRequest` | `protocol/Handler.kt` | `dispatch(request).copy(generation = request.generation)`; a request that `Request.fromJson` refuses still gets `readGeneration(json)` on its error |
| `BidirectionalMessageRouter.processMessage` | `remote/BidirectionalMessageRouter.kt` | Parses the message as JSON, then passes inbound requests to `RequestHandler.handleRawRequest` |
| `StreamPairingSession.routeTransportMethod` | `transport/StreamPairingSession.kt` | USB: echo on the answers of `PasswordStoreMethods` and `SealStoreMethods`, and on the refusal while the app is locked |
| `StreamPairingSession.rejectUnpaired`, `handlePairingConfirm`, `refuseRepeatedConfirm` | same file | USB and TCP: echo on `PAIRING_REQUIRED` and on `pairing.confirm` answers |
| `StreamPairingSession.deniedReply`, `fitOneFrame` | same file | USB and TCP: echo on the error sent in place of a reply that was refused or is too large for one frame |
| `confirmAlreadyPaired` | same file | Top-level function: the `pairing.confirm` answer on a confirmed session, for USB, TCP and BLE GATT |
| `GattServer.rejectUnpaired`, `handlePairingConfirmIfNeeded`, `deniedReply` | `ble/GattServer.kt` | BLE GATT: the same refusals and `pairing.confirm` answers |
| `GattServer.answerMessage`, `RequestHandler.createErrorResponse` | `ble/GattServer.kt`, `protocol/Handler.kt` | BLE GATT: echo on the `INTERNAL_ERROR` for a message that could not be processed |
| `BleClient.dispatchInboundRequest` | `ble/BleClient.kt` | Phone-initiated sessions: echo on its own refusals |
| `FrameBudget.GENERATION_RESERVE` | `usb/FrameBudget.kt` | Reserves `,"generation":18446744073709551615` in `RESULT_BUDGET` so a USB store result still fits one frame |

## Wire methods and Android entry points

- No method of its own. The member applies to JSON-RPC requests on every
  transport: BLE GATT, TCP, USB and phone-initiated BLE sessions.
- Request: `{"id":7,"generation":42,"method":"...","params":{...}}`.
  Response: `{"id":7,"generation":42,"result":{...}}` or with `error`.
- Only the top-level member counts; a `generation` inside `params` is not the
  request's.
- The phone does not set `generation` on its own outbound requests.

## Main flow

The flow on a session the desktop opened:

```mermaid
sequenceDiagram
    participant Desk as go-xkms desktop
    participant SPS as Transport session
    participant Router as BidirectionalMessageRouter
    participant RH as RequestHandler

    Desk->>SPS: encrypted {"id":7,"generation":42,"method":...}
    alt not yet paired, not pairing.confirm
        SPS-->>Desk: PAIRING_REQUIRED, generation = readGeneration(text)
    else pairing.confirm
        SPS-->>Desk: result or PAIRING_REJECTED, generation = readGeneration(text)
    else USB store family
        SPS->>SPS: routeTransportMethod: family.handle(request), then copy(generation)
        SPS-->>Desk: response with generation 42
    else every other method
        SPS->>Router: processMessage(plaintext)
        Router->>RH: handleRawRequest(plaintext)
        RH->>RH: Request.fromJson (readGeneration)
        RH->>RH: dispatch(request).copy(generation = request.generation)
        RH-->>Router: {"id":7,"generation":42,...}
        Router-->>SPS: the same bytes
        SPS-->>Desk: encrypted response
    end
```

On a phone-initiated session `BleClient.dispatchInboundRequest` passes
`local.attestDevice` to `RequestHandler.handleRawRequest` without the router
and refuses every other method itself.

## Errors and refusals

- A `generation` that is a string or null, is negative, has a sign, a leading
  zero, a fraction or an exponent, or is above the uint64 range is treated as
  absent.
- `handleRawRequest` answers a request it cannot parse with an error that
  carries the generation if it can be read, and the request's `id`, or a null
  `id` when that cannot be read. A message malformed only after the
  `generation` member keeps it; one malformed before it, or text that is not
  JSON, gets an error without one.
- `BidirectionalMessageRouter.processMessage` throws on text that is not valid
  JSON, so on a paired session such text does not reach `handleRawRequest`.
  `GattServer.answerMessage` then answers `INTERNAL_ERROR` (-32603) through
  `RequestHandler.createErrorResponse`, as it does for a valid request whose
  handling throws. That error carries `readGeneration` of the message text: a
  message malformed only after the `generation` member keeps it; one malformed
  before it, text that is not JSON, or a message without the member gets an
  error without one. A USB or TCP session ends without an answer.
- Before pairing, a message that is not valid JSON or has no `method` gets no
  answer.
- Refusals that echo the generation: `PAIRING_REQUIRED` (-32043),
  `PAIRING_REJECTED` (-32017), `OPERATION_DENIED` (-32011) for a USB store
  method while the app is locked and for a reply whose key sharing permission
  was revoked before it was sent, `INTERNAL_ERROR` (-32603) for a USB or TCP
  reply over one frame, `METHOD_NOT_FOUND` (-32601) and `INTERNAL_ERROR` from
  `BleClient`, and every handler error.
- `FrameBudget` keeps the reserve for every response, whether or not the
  request sent a generation.

## Tests

JVM tests, under `app/src/test/kotlin/com/automatethethings/xkey/`:

- `protocol/GenerationEchoTest.kt`: success and error paths, `0`,
  `Long.MAX_VALUE` and the largest uint64, a generation after `params`, inside
  `params`, a missing id, truncated and malformed text, and `readGeneration`
  itself.
- `transport/StreamGenerationEchoTest.kt`: `PAIRING_REQUIRED`,
  `pairing.confirm` answers and transport methods on a stream session.
- `transport/StreamOversizedReplyTest.kt`: the error for a reply over one
  frame.
- `ble/GattServerGenerationEchoTest.kt`: `PAIRING_REQUIRED` and
  `pairing.confirm` answers over BLE GATT, and the `INTERNAL_ERROR` for a
  message malformed after or before its generation, for text that is not JSON
  and for a request whose handling throws.
- `ble/BleClientGenerationEchoTest.kt`: the refusals on a phone-initiated
  session.
- `usb/FrameBudgetTest.kt`: the reserve and the frame budget with the widest
  generation.

Instrumented test:
`app/src/androidTest/kotlin/com/automatethethings/xkey/e2e/ProtocolIntegrationTest.kt`
checks the echo on several method families, on errors and across the uint64
range.

## Related features

- [usb-transport](../usb-transport/architecture.md) and [tcp-pairing](../tcp-pairing/architecture.md): the stream sessions and the USB store families.
- [phone-initiated-pairing](../phone-initiated-pairing/architecture.md): `BleClient` refusals.
- [device-attestation](../device-attestation/architecture.md): `local.attestDevice` answers carry it like any method.
