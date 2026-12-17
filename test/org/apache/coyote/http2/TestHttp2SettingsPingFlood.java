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

import java.io.ByteArrayOutputStream;
import java.io.IOException;

import org.junit.Assert;
import org.junit.Test;

/**
 * Tests for the HTTP/2 overhead protection against a client that floods the
 * connection with control frames (SETTINGS, PING) rather than sending
 * requests (CVE-2019-0199). Such a connection must be closed with an
 * ENHANCE_YOUR_CALM error.
 */
public class TestHttp2SettingsPingFlood extends Http2TestBase {

    private static final int FLOOD_FRAME_COUNT = 50;

    private static final byte[] FLOOD_PING_PAYLOAD = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 };

    private static final byte[] FINAL_PING_PAYLOAD = new byte[] { 9, 9, 9, 9, 9, 9, 9, 9 };


    @Test
    public void testSettingsFlood() throws Exception {
        http2Connect();

        ByteArrayOutputStream attack = new ByteArrayOutputStream();
        for (int i = 0; i < FLOOD_FRAME_COUNT; i++) {
            attack.write(buildSingleSettingFrame(Setting.MAX_CONCURRENT_STREAMS.getId(), 100));
        }
        attack.write(buildPingFrame(FINAL_PING_PAYLOAD));

        sendAttack(attack.toByteArray());

        assertConnectionClosedForOverhead();
    }


    @Test
    public void testPingFlood() throws Exception {
        http2Connect();

        ByteArrayOutputStream attack = new ByteArrayOutputStream();
        for (int i = 0; i < FLOOD_FRAME_COUNT; i++) {
            attack.write(buildPingFrame(FLOOD_PING_PAYLOAD));
        }
        attack.write(buildPingFrame(FINAL_PING_PAYLOAD));

        sendAttack(attack.toByteArray());

        assertConnectionClosedForOverhead();
    }


    /*
     * A client that sends the occasional SETTINGS and PING frame alongside
     * normal requests must not have the connection closed.
     */
    @Test
    public void testOccasionalControlFramesAllowed() throws Exception {
        http2Connect();

        sendSettings(0, false, new SettingValue(Setting.MAX_CONCURRENT_STREAMS.getId(), 100));
        sendPing(0, false, FLOOD_PING_PAYLOAD);
        sendSimpleGetRequest(3);

        String trace;
        int frameCount = 0;
        do {
            parser.readFrame(true);
            trace = output.getTrace();
            frameCount++;
        } while (!trace.contains("3-EndOfStream") && !trace.contains("0-Goaway-") &&
                frameCount < 100);

        Assert.assertFalse(trace, trace.contains("0-Goaway-"));
        Assert.assertTrue(trace, trace.contains("3-EndOfStream"));
    }


    private void sendAttack(byte[] attack) {
        try {
            os.write(attack);
            os.flush();
        } catch (IOException ioe) {
            // Possible if the server has already closed the connection
        }
    }


    private void assertConnectionClosedForOverhead() throws Exception {
        String finalPingAck = "0-Ping-Ack-[9,9,9,9,9,9,9,9]";
        boolean closed = false;
        String trace = output.getTrace();
        try {
            // Read until the server closes the connection or responds to the
            // final PING sent after the flood.
            while (!trace.contains("0-Goaway-") && !trace.contains(finalPingAck)) {
                parser.readFrame(true);
                trace = output.getTrace();
            }
        } catch (IOException ioe) {
            // The server closed the connection
            closed = true;
            trace = output.getTrace();
        }

        // If the final PING was acknowledged the server continued to process
        // frames after the overhead limit should have been exceeded.
        Assert.assertFalse("Connection was not closed: " + trace, trace.contains(finalPingAck));

        if (!closed || trace.contains("0-Goaway-")) {
            String goaway = trace.substring(trace.indexOf("0-Goaway-"));
            Assert.assertTrue(goaway, goaway.matches(
                    "(?s)0-Goaway-\\[\\d+\\]-\\[" + Http2Error.ENHANCE_YOUR_CALM.getCode() + "\\]-\\[.*"));
        }
    }


    private static byte[] buildSingleSettingFrame(int settingId, long value) {
        byte[] settingFrame = new byte[9 + 6];
        // length
        ByteUtil.setThreeBytes(settingFrame, 0, 6);
        // type
        settingFrame[3] = FrameType.SETTINGS.getIdByte();
        // No flags
        // Stream 0
        // Payload
        ByteUtil.setTwoBytes(settingFrame, 9, settingId);
        ByteUtil.setFourBytes(settingFrame, 11, value);
        return settingFrame;
    }


    private static byte[] buildPingFrame(byte[] payload) {
        byte[] pingFrame = new byte[9 + payload.length];
        // length
        ByteUtil.setThreeBytes(pingFrame, 0, payload.length);
        // Type
        pingFrame[3] = FrameType.PING.getIdByte();
        // No flags
        // Stream 0
        System.arraycopy(payload, 0, pingFrame, 9, payload.length);
        return pingFrame;
    }
}
