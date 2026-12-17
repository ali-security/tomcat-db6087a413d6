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
package org.apache.catalina.session;

import java.io.File;

import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Host;
import org.apache.catalina.Session;
import org.apache.catalina.startup.LoggingBaseTest;
import org.apache.tomcat.unittest.TesterContext;
import org.apache.tomcat.unittest.TesterHost;

public class TestFileStore extends LoggingBaseTest {

    private static final String FILE_EXT = ".session";

    private File storeDir;
    private FileStore store;


    @Before
    @Override
    public void setUp() throws Exception {
        super.setUp();
        storeDir = new File(getTemporaryDirectory(), "store");
        store = createStore(storeDir);
    }


    @Test
    public void testSaveAndLoad() throws Exception {
        saveSession(store, "valid");
        Assert.assertTrue(new File(storeDir, "valid" + FILE_EXT).isFile());

        Session session = store.load("valid");
        Assert.assertNotNull(session);
        Assert.assertEquals("valid", session.getIdInternal());

        store.remove("valid");
        Assert.assertFalse(new File(storeDir, "valid" + FILE_EXT).exists());
    }


    @Test
    public void testLoadOutsideStorageDirectory() throws Exception {
        // A file placed outside of the storage directory
        File outside = createOutsideSession(getTemporaryDirectory(), "outside");

        // A session ID that tries to traverse out of the storage directory
        // must not cause that file to be deserialized
        Session session = store.load(".." + File.separator + "outside");
        Assert.assertNull(session);
        session = store.load("../outside");
        Assert.assertNull(session);
        Assert.assertTrue(outside.isFile());
    }


    @Test
    public void testRemoveOutsideStorageDirectory() throws Exception {
        File outside = createOutsideSession(getTemporaryDirectory(), "outside");

        store.remove("../outside");
        Assert.assertTrue(outside.isFile());
    }


    @Test
    public void testSaveOutsideStorageDirectory() throws Exception {
        File outside = new File(getTemporaryDirectory(), "outside" + FILE_EXT);
        Assert.assertFalse(outside.exists());

        saveSession(store, "../outside");
        Assert.assertFalse(outside.exists());
    }


    /*
     * The canonical path of the session file must be tested as a path rather
     * than as a String. A sibling directory whose name starts with the name of
     * the storage directory (store -> store-other) is outside of the storage
     * directory.
     */
    @Test
    public void testLoadSiblingDirectoryWithCommonPrefix() throws Exception {
        File sibling = new File(getTemporaryDirectory(), "store-other");
        File outside = createOutsideSession(sibling, "outside");

        Session session = store.load("../store-other/outside");
        Assert.assertNull(session);
        Assert.assertTrue(outside.isFile());
    }


    @Test
    public void testRemoveSiblingDirectoryWithCommonPrefix() throws Exception {
        File sibling = new File(getTemporaryDirectory(), "store-other");
        File outside = createOutsideSession(sibling, "outside");

        store.remove("../store-other/outside");
        Assert.assertTrue(outside.isFile());
    }


    @Test
    public void testSaveSiblingDirectoryWithCommonPrefix() throws Exception {
        File sibling = new File(getTemporaryDirectory(), "store-other");
        Assert.assertTrue(sibling.mkdirs());
        File outside = new File(sibling, "saved" + FILE_EXT);

        saveSession(store, "../store-other/saved");
        Assert.assertFalse(outside.exists());
    }


    private File createOutsideSession(File dir, String id) throws Exception {
        FileStore outsideStore = createStore(dir);
        saveSession(outsideStore, id);
        File outside = new File(dir, id + FILE_EXT);
        Assert.assertTrue(outside.isFile());
        return outside;
    }


    private static FileStore createStore(File dir) {
        Host host = new TesterHost();
        Context context = new TesterContext();
        context.setParent(host);

        PersistentManager manager = new PersistentManager();
        manager.setContext(context);

        FileStore fileStore = new FileStore();
        fileStore.setDirectory(dir.getAbsolutePath());
        manager.setStore(fileStore);
        return fileStore;
    }


    private static void saveSession(FileStore fileStore, String id) throws Exception {
        StandardSession session =
                (StandardSession) fileStore.getManager().createEmptySession();
        session.setValid(true);
        session.setCreationTime(System.currentTimeMillis());
        session.setMaxInactiveInterval(60);
        session.setId(id, false);
        fileStore.save(session);
    }
}
