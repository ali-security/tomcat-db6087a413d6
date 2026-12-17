/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.coyote.http2;

import java.nio.ByteBuffer;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.connector.Connector;
import org.apache.coyote.Adapter;
import org.apache.coyote.Request;
import org.apache.coyote.http11.upgrade.InternalHttpUpgradeHandler;
import org.apache.tomcat.util.http.MimeHeaders;

/**
 * Tests for the counting of active (remote) HTTP/2 streams (CVE-2024-34750).
 * <p>
 * A stream must be added to, and removed from, the count of active streams no
 * more than once and must be removed once it is no longer active. The count of
 * active streams is used to enforce the maximum number of concurrent streams.
 * If the count is not maintained correctly, the count drifts upwards (until
 * every new stream is refused) or downwards (allowing the client to exceed the
 * configured limit).
 */
public class TestHttp2ActiveStreamCount extends Http2TestBase {

    private static final AtomicReference<Http2UpgradeHandler> HANDLER = new AtomicReference<>();


    /*
     * A stream that is reset by the client while it is still active is removed
     * from the active stream count by the reset. When the response for that
     * stream subsequently completes, the end of stream processing attempts to
     * remove the same stream from the active stream count a second time. That
     * second removal must be a NO-OP.
     */
    @Test
    public void testStreamRemovedFromActiveCountOnceOnly() throws Exception {
        Http2UpgradeHandler handler = new Http2UpgradeHandler(new Http2Protocol(), null, null);
        Stream stream = new Stream(Integer.valueOf(3), handler);

        // Client sends HEADERS with the end of stream flag set
        stream.receivedStartOfHeaders(false);
        stream.incrementActiveRemoteStreamCount();
        Assert.assertEquals(1, handler.activeRemoteStreamCount.get());
        stream.receivedEndOfStream();
        // Stream is half closed (remote) so it is still active
        Assert.assertTrue(stream.isActive());

        // Client resets the stream while the response is still being written.
        // This mirrors what Http2UpgradeHandler.reset() does for a stream that
        // is still active when the RST_STREAM frame is received.
        stream.receiveReset(Http2Error.CANCEL.getCode());
        Assert.assertFalse(stream.isActive());
        handler.decrementActiveRemoteStreamCount(stream);
        Assert.assertEquals(0, handler.activeRemoteStreamCount.get());

        // The response then completes. This mirrors what
        // Http2UpgradeHandler.writeBody() does when the end of stream is sent.
        stream.sentEndOfStream();
        if (!stream.isActive()) {
            handler.decrementActiveRemoteStreamCount(stream);
        }
        Assert.assertEquals("Stream removed from the active stream count more than once",
                0, handler.activeRemoteStreamCount.get());

        // Any further attempts must also be NO-OPs
        handler.decrementActiveRemoteStreamCount(stream);
        Assert.assertEquals("Stream removed from the active stream count more than once",
                0, handler.activeRemoteStreamCount.get());
    }


    /*
     * A stream that was never added to the active stream count (e.g. a stream
     * created by a PRIORITY frame that never receives a HEADERS frame or a
     * pushed stream) must never be removed from it.
     */
    @Test
    public void testStreamNotRemovedFromActiveCountIfNeverAdded() throws Exception {
        Http2UpgradeHandler handler = new Http2UpgradeHandler(new Http2Protocol(), null, null);
        Stream stream = new Stream(Integer.valueOf(3), handler);

        handler.decrementActiveRemoteStreamCount(stream);
        Assert.assertEquals("Stream removed from the active stream count without being added",
                0, handler.activeRemoteStreamCount.get());
    }


    /*
     * A stream must only be added to the active stream count once no matter how
     * many HEADERS frames (e.g. request headers followed by trailer fields) it
     * receives.
     */
    @Test
    public void testStreamAddedToActiveCountOnceOnly() throws Exception {
        Http2UpgradeHandler handler = new Http2UpgradeHandler(new Http2Protocol(), null, null);
        Stream stream = new Stream(Integer.valueOf(3), handler);

        stream.incrementActiveRemoteStreamCount();
        stream.incrementActiveRemoteStreamCount();
        stream.incrementActiveRemoteStreamCount();
        Assert.assertEquals("Stream added to the active stream count more than once",
                1, handler.activeRemoteStreamCount.get());

        handler.decrementActiveRemoteStreamCount(stream);
        Assert.assertEquals(0, handler.activeRemoteStreamCount.get());
    }


    /*
     * End to end test. A stream that is reset by the server because the request
     * headers exceed the configured limits must be removed from the count of
     * active streams. Note that the stream is added to that count as soon as
     * the HEADERS frame starts to be processed - before the point at which the
     * limits are found to have been exceeded. If it is not removed, the leaked
     * count means the next stream exceeds the (deliberately low) maximum
     * concurrent streams limit and is refused.
     */
    @Test
    public void testStreamResetByServerReturnsActiveStreamCountToZero() throws Exception {
        Http2Protocol http2Protocol = enableTesterHttp2(1);
        // Ensure the request below exceeds the header count limit
        http2Protocol.setMaxHeaderCount(10);
        Http2UpgradeHandler handler = startAndConnect(1);

        // Too many headers. The server resets the stream.
        sendGetRequestWithCustomHeaders(3, 20, 32);

        parser.readFrame(true);
        Assert.assertEquals("3-RST-[" + Http2Error.ENHANCE_YOUR_CALM.getCode() + "]\n",
                output.getTrace());
        output.clearTrace();

        awaitActiveStreamCount(handler, 0);

        // The connection must still be usable and the new stream must not be
        // refused for exceeding the maximum concurrent streams limit
        sendSimpleGetRequest(5);
        parser.readFrame(true);
        Assert.assertTrue(output.getTrace(), output.getTrace().startsWith("5-HeadersStart\n"));
        parser.readFrame(true);
        Assert.assertEquals(getSimpleResponseTrace(5), output.getTrace());
        output.clearTrace();

        awaitActiveStreamCount(handler, 0);
    }


    /*
     * End to end test. A stream that is reset by the client while the response
     * is still being written (the response is larger than the flow control
     * window so the response can not complete) is removed from the count of
     * active streams by the reset. The subsequent completion of the (aborted)
     * response must not remove the same stream from that count a second time.
     */
    @Test
    public void testClientResetWhileActiveReturnsActiveStreamCountToZero() throws Exception {
        enableTesterHttp2(200);
        Http2UpgradeHandler handler = startAndConnect(200);

        // A response that is larger than the flow control window so the server
        // is still writing it when the reset arrives.
        sendLargeGetRequest(3);
        // Read the response headers. The stream is now active on the server.
        parser.readFrame(true);
        output.clearTrace();
        awaitActiveStreamCount(handler, 1);

        sendRst(3, Http2Error.CANCEL.getCode());

        // The reset removes the stream from the count of active streams
        awaitActiveStreamCount(handler, 0);

        // Allow the server to finish processing the reset stream. The count
        // must remain at zero rather than dropping below it.
        Thread.sleep(1000);
        Assert.assertEquals("Stream removed from the active stream count more than once",
                0, handler.activeRemoteStreamCount.get());
    }


    /*
     * End to end test. Request trailer fields are sent in a second HEADERS
     * frame on an existing stream. That second HEADERS frame must not add the
     * stream to the count of active streams a second time. If it does, the
     * request is refused for exceeding the (deliberately low) maximum
     * concurrent streams limit and the count never returns to zero.
     */
    @Test
    public void testRequestTrailersReturnActiveStreamCountToZero() throws Exception {
        Http2Protocol http2Protocol = enableTesterHttp2(1);
        http2Protocol.setAllowedTrailerHeaders(TRAILER_HEADER_NAME);
        Http2UpgradeHandler handler = startAndConnect(1);

        sendPostRequestWithTrailers(3);
        readFramesUntilEndOfStream(3);
        awaitActiveStreamCount(handler, 0);

        // A second request with trailers on the same connection must also work
        sendPostRequestWithTrailers(5);
        readFramesUntilEndOfStream(5);
        awaitActiveStreamCount(handler, 0);
    }


    private Http2UpgradeHandler startAndConnect(long maxConcurrentStreams) throws Exception {
        HANDLER.set(null);

        configureAndStartWebApplication();
        openClientConnection();
        doHttpUpgrade();
        sendClientPreface();
        validateInitialResponse(maxConcurrentStreams);

        Http2UpgradeHandler handler = HANDLER.get();
        Assert.assertNotNull("Failed to obtain the connection's upgrade handler", handler);
        awaitActiveStreamCount(handler, 0);
        return handler;
    }


    /*
     * As per Http2TestBase.validateHttp2InitialResponse() but for any value of
     * the maximum concurrent streams setting.
     */
    private void validateInitialResponse(long maxConcurrentStreams) throws Exception {
        parser.readFrame(true);
        parser.readFrame(true);
        parser.readFrame(true);
        parser.readFrame(true);
        parser.readFrame(true);

        Assert.assertEquals("0-Settings-[3]-[" + maxConcurrentStreams + "]\n" +
                "0-Settings-End\n" +
                "0-Settings-Ack\n" +
                "0-Ping-[0,0,0,0,0,0,0,1]\n" +
                getSimpleResponseTrace(1)
                , output.getTrace());
        output.clearTrace();
    }


    private void sendPostRequestWithTrailers(int streamId) throws Exception {
        byte[] headersFrameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(128);
        byte[] dataFrameHeader = new byte[9];
        ByteBuffer dataPayload = ByteBuffer.allocate(256);
        byte[] trailerFrameHeader = new byte[9];
        ByteBuffer trailerPayload = ByteBuffer.allocate(256);

        buildPostRequest(headersFrameHeader, headersPayload, false, dataFrameHeader, dataPayload,
                null, trailerFrameHeader, trailerPayload, streamId);

        writeFrame(headersFrameHeader, headersPayload);
        writeFrame(dataFrameHeader, dataPayload);
        writeFrame(trailerFrameHeader, trailerPayload);
    }


    /*
     * Read frames until the end of the response (or a reset) is seen for the
     * given stream. The number of frames read is bounded so a missing frame
     * triggers a test failure rather than a hang.
     */
    private void readFramesUntilEndOfStream(int streamId) throws Exception {
        String eos = streamId + "-EndOfStream\n";
        String rst = streamId + "-RST-";
        for (int i = 0; i < 20 && !output.getTrace().contains(eos) &&
                !output.getTrace().contains(rst); i++) {
            parser.readFrame(true);
        }
        String trace = output.getTrace();
        Assert.assertFalse(trace, trace.contains(rst));
        Assert.assertTrue(trace, trace.contains(eos));
        output.clearTrace();
    }


    /*
     * The count of active streams is updated by the thread processing the
     * stream which is not the thread running this test so allow a little time
     * for the expected value to be reached.
     */
    private static void awaitActiveStreamCount(Http2UpgradeHandler handler, int expected)
            throws InterruptedException {
        int count = handler.activeRemoteStreamCount.get();
        long endTime = System.currentTimeMillis() + 10000;
        while (count != expected && System.currentTimeMillis() < endTime) {
            Thread.sleep(20);
            count = handler.activeRemoteStreamCount.get();
        }
        Assert.assertEquals("Unexpected count of active streams", expected, count);
    }


    private void sendGetRequestWithCustomHeaders(int streamId, int headerCount, int headerSize)
            throws Exception {
        StringBuilder headerValue = new StringBuilder(headerSize);
        for (int i = 0; i < headerSize; i++) {
            headerValue.append('a');
        }
        String v = headerValue.toString();

        MimeHeaders headers = new MimeHeaders();
        headers.addValue(":method").setString("GET");
        headers.addValue(":scheme").setString("http");
        headers.addValue(":path").setString("/simple");
        headers.addValue(":authority").setString("localhost:" + getPort());
        for (int i = 0; i < headerCount; i++) {
            headers.addValue("x-tomcattest" + i).setString(v);
        }

        ByteBuffer headersPayload = ByteBuffer.allocate(8 * 1024);
        HpackEncoder.State state = hpackEncoder.encode(headers, headersPayload);
        Assert.assertEquals(HpackEncoder.State.COMPLETE, state);
        headersPayload.flip();

        byte[] frameHeader = new byte[9];
        ByteUtil.setThreeBytes(frameHeader, 0, headersPayload.limit());
        frameHeader[3] = FrameType.HEADERS.getIdByte();
        // Flags. end of headers (0x04) and end of stream (0x01)
        frameHeader[4] = 0x05;
        ByteUtil.set31Bits(frameHeader, 5, streamId);

        writeFrame(frameHeader, headersPayload);
    }


    /*
     * As per Http2TestBase.enableHttp2() but using an upgrade protocol that
     * exposes the Http2UpgradeHandler created for the connection.
     */
    private Http2Protocol enableTesterHttp2(long maxConcurrentStreams) {
        Connector connector = getTomcatInstance().getConnector();
        Http2Protocol http2Protocol = new TesterHttp2Protocol();
        // Short timeouts for now. May need to increase these for CI systems.
        http2Protocol.setReadTimeout(2000);
        http2Protocol.setKeepAliveTimeout(5000);
        http2Protocol.setWriteTimeout(2000);
        http2Protocol.setMaxConcurrentStreams(maxConcurrentStreams);
        connector.addUpgradeProtocol(http2Protocol);
        return http2Protocol;
    }


    private static class TesterHttp2Protocol extends Http2Protocol {

        @Override
        public InternalHttpUpgradeHandler getInternalUpgradeHandler(Adapter adapter,
                Request coyoteRequest) {
            InternalHttpUpgradeHandler result =
                    super.getInternalUpgradeHandler(adapter, coyoteRequest);
            HANDLER.set((Http2UpgradeHandler) result);
            return result;
        }
    }
}
