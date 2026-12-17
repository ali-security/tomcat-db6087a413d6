/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.webresources;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileAttribute;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.Assume;
import org.junit.BeforeClass;
import org.junit.Test;

import org.apache.catalina.WebResource;
import org.apache.catalina.startup.ExpandWar;

/*
 * Tests for the additional checks performed by AbstractFileResourceSet when
 * mapping a requested path to a file (CVE-2021-24122).
 */
public class TestAbstractFileResourceSet {

    private static Path tempDir;
    private static File baseDir;
    private static boolean symlinksSupported;

    @BeforeClass
    public static void before() throws IOException {
        tempDir = Files.createTempDirectory("test", new FileAttribute[0]);
        baseDir = new File(tempDir.toFile(), "base");
        Assert.assertTrue(baseDir.mkdirs());
        File webInf = new File(baseDir, "WEB-INF");
        Assert.assertTrue(webInf.mkdirs());

        writeFile(new File(baseDir, "index.jsp"), "<%= \"index\" %>");
        writeFile(new File(webInf, "web.xml"), "<web-app/>");

        try {
            Files.createSymbolicLink(new File(baseDir, "link.jsp").toPath(),
                    new File(baseDir, "index.jsp").toPath());
            Files.createSymbolicLink(new File(webInf, "link.xml").toPath(),
                    new File(webInf, "web.xml").toPath());
            symlinksSupported = true;
        } catch (IOException | UnsupportedOperationException | SecurityException e) {
            symlinksSupported = false;
        }
    }


    @AfterClass
    public static void after() {
        ExpandWar.delete(tempDir.toFile());
    }


    /*
     * ':' is used by NTFS to identify alternate data streams (e.g.
     * "index.jsp::$DATA") and is known to trigger unexpected results from
     * File#getCanonicalPath() on Windows. Such names must be rejected.
     */
    @Test
    public void testInvalidWindowsFilenameColon() throws Exception {
        Assert.assertTrue(isInvalidWindowsFilename("/index.jsp::$DATA"));
        Assert.assertTrue(isInvalidWindowsFilename("/index.jsp:"));
        Assert.assertTrue(isInvalidWindowsFilename("/index.jsp:stream"));
        Assert.assertTrue(isInvalidWindowsFilename("/WEB-INF/web.xml::$DATA"));
    }


    @Test
    public void testInvalidWindowsFilenameExisting() throws Exception {
        Assert.assertTrue(isInvalidWindowsFilename("/index.jsp\""));
        Assert.assertTrue(isInvalidWindowsFilename("/index<.jsp"));
        Assert.assertTrue(isInvalidWindowsFilename("/index>.jsp"));
        Assert.assertTrue(isInvalidWindowsFilename("/index.jsp "));
    }


    @Test
    public void testValidWindowsFilename() throws Exception {
        Assert.assertFalse(isInvalidWindowsFilename(""));
        Assert.assertFalse(isInvalidWindowsFilename("/index.jsp"));
        Assert.assertFalse(isInvalidWindowsFilename("/WEB-INF/web.xml"));
        Assert.assertFalse(isInvalidWindowsFilename("/a b/c.d.jsp"));
    }


    /*
     * End to end check that a request for an NTFS alternate data stream never
     * returns the underlying resource.
     */
    @Test
    public void testAlternateDataStreamNotServed() throws Exception {
        TesterWebResourceRoot root = createRoot();
        try {
            WebResource resource = root.getResource("/index.jsp");
            Assert.assertTrue(resource.exists());

            resource = root.getResource("/index.jsp::$DATA");
            Assert.assertFalse(resource.exists());

            resource = root.getResource("/WEB-INF/web.xml::$DATA");
            Assert.assertFalse(resource.exists());
        } finally {
            root.stop();
            root.destroy();
        }
    }


    /*
     * A path that resolves to a file inside the base but whose canonical path
     * does not match the requested path (e.g. a symlink with allowLinking
     * disabled) must not be served.
     */
    @Test
    public void testCanonicalPathMismatchNotServed() throws Exception {
        Assume.assumeTrue("Symlinks not supported", symlinksSupported);

        TesterWebResourceRoot root = createRoot();
        try {
            WebResource resource = root.getResource("/link.jsp");
            Assert.assertFalse(resource.exists());

            resource = root.getResource("/WEB-INF/link.xml");
            Assert.assertFalse(resource.exists());

            // The target files remain accessible
            Assert.assertTrue(root.getResource("/index.jsp").exists());
            Assert.assertTrue(root.getResource("/WEB-INF/web.xml").exists());
        } finally {
            root.stop();
            root.destroy();
        }
    }


    private static TesterWebResourceRoot createRoot() throws Exception {
        TesterWebResourceRoot root = new TesterWebResourceRoot();
        DirResourceSet webResourceSet =
                new DirResourceSet(root, "/", baseDir.getAbsolutePath(), "/");
        root.setMainResources(webResourceSet);
        root.start();
        return root;
    }


    private static boolean isInvalidWindowsFilename(String name) throws Exception {
        Method m = AbstractFileResourceSet.class.getDeclaredMethod(
                "isInvalidWindowsFilename", String.class);
        m.setAccessible(true);
        return ((Boolean) m.invoke(new DirResourceSet(), name)).booleanValue();
    }


    private static void writeFile(File f, String content) throws IOException {
        try (OutputStream os = new FileOutputStream(f)) {
            os.write(content.getBytes(StandardCharsets.UTF_8));
        }
    }
}
