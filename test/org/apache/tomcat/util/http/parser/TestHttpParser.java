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
package org.apache.tomcat.util.http.parser;

import org.junit.Assert;
import org.junit.Test;

public class TestHttpParser {

    @Test
    public void testTokenDel() {
        Assert.assertFalse("DEL is not a token", HttpParser.isToken(127));
    }


    @Test
    public void testControl() {
        for (int i = 0; i < 32; i++) {
            Assert.assertTrue(Integer.toString(i), HttpParser.isControl(i));
        }
        Assert.assertTrue("DEL is a control character", HttpParser.isControl(127));
        Assert.assertFalse(HttpParser.isControl(' '));
        Assert.assertFalse(HttpParser.isControl('a'));
        Assert.assertFalse(HttpParser.isControl('~'));
        // obs-text (negative bytes) and values outside the ASCII range are not
        // control characters
        Assert.assertFalse(HttpParser.isControl(-1));
        Assert.assertFalse(HttpParser.isControl(-128));
        Assert.assertFalse(HttpParser.isControl(128));
        Assert.assertFalse(HttpParser.isControl(255));
    }
}
