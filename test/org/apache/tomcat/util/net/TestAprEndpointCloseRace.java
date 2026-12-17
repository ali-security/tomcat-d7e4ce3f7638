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
package org.apache.tomcat.util.net;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import org.junit.Assert;
import org.junit.Test;

import org.easymock.EasyMock;

/**
 * White-box regression test for CVE-2025-52434.
 *
 * The APR/native connector could crash the JVM when a socket was closed while
 * another thread was populating remote/local address information via native
 * calls, or processing or writing to the socket. Socket processing, HTTP/2
 * writes and socket option processing all synchronize on the socket wrapper,
 * so the fix makes {@code close()} and each {@code populate*()} method take
 * the same monitor. A close can therefore never run while another thread is
 * using the native socket.
 *
 * This test exercises the locking contract without ever reaching JNI: it uses a
 * fresh {@link AprEndpoint} (no SSL) so no SSL output buffer is allocated, and
 * it forces the wrapper into the closed state so every {@code populate*()}
 * returns at the closed guard and {@code close()} does not hand the socket to
 * the poller. The native APR layer is therefore never invoked.
 */
public class TestAprEndpointCloseRace {

    @SuppressWarnings("unchecked")
    private AprEndpoint.AprSocketWrapper newClosedWrapper() throws Exception {
        AprEndpoint endpoint = new AprEndpoint();
        // close() releases the processor via the handler
        AbstractEndpoint.Handler<Long> handler = EasyMock.createNiceMock(AbstractEndpoint.Handler.class);
        EasyMock.replay(handler);
        endpoint.setHandler(handler);
        // Fresh endpoint => isSSLEnabled() is false => no SSL output buffer, so
        // constructing the wrapper touches no native code.
        AprEndpoint.AprSocketWrapper wrapper =
                new AprEndpoint.AprSocketWrapper(Long.valueOf(1), endpoint);
        // Marking the wrapper closed makes every populate*() bail at the closed
        // guard and makes close() a no-op, so JNI is never reached.
        wrapper.closed.set(true);
        return wrapper;
    }

    private enum Op {
        CLOSE, REMOTE_ADDR, REMOTE_HOST, REMOTE_PORT, LOCAL_NAME, LOCAL_ADDR, LOCAL_PORT
    }

    @Test
    public void testCloseBlocksOnWrapperMonitor() throws Exception {
        assertBlocksOnMonitor(Op.CLOSE);
    }

    @Test
    public void testPopulateRemoteAddrBlocksOnWrapperMonitor() throws Exception {
        assertBlocksOnMonitor(Op.REMOTE_ADDR);
    }

    @Test
    public void testPopulateRemoteHostBlocksOnWrapperMonitor() throws Exception {
        assertBlocksOnMonitor(Op.REMOTE_HOST);
    }

    @Test
    public void testPopulateRemotePortBlocksOnWrapperMonitor() throws Exception {
        assertBlocksOnMonitor(Op.REMOTE_PORT);
    }

    @Test
    public void testPopulateLocalNameBlocksOnWrapperMonitor() throws Exception {
        assertBlocksOnMonitor(Op.LOCAL_NAME);
    }

    @Test
    public void testPopulateLocalAddrBlocksOnWrapperMonitor() throws Exception {
        assertBlocksOnMonitor(Op.LOCAL_ADDR);
    }

    @Test
    public void testPopulateLocalPortBlocksOnWrapperMonitor() throws Exception {
        assertBlocksOnMonitor(Op.LOCAL_PORT);
    }

    /*
     * While this thread holds the wrapper monitor, as socket processing and
     * HTTP/2 writes do, the operation on another thread must block on it and
     * must only complete once the monitor is released.
     */
    private void assertBlocksOnMonitor(final Op op) throws Exception {
        final AprEndpoint.AprSocketWrapper wrapper = newClosedWrapper();
        final CountDownLatch finished = new CountDownLatch(1);

        Thread worker = new Thread(new Runnable() {
            @Override
            public void run() {
                invoke(wrapper, op);
                finished.countDown();
            }
        });
        worker.setDaemon(true);

        synchronized (wrapper) {
            worker.start();

            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (worker.getState() != Thread.State.BLOCKED && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            Assert.assertEquals(op + " did not block on the wrapper monitor", Thread.State.BLOCKED,
                    worker.getState());
            Assert.assertEquals(op + " completed while the wrapper monitor was held", 1, finished.getCount());
        }

        // After releasing the monitor, the worker must be able to proceed.
        Assert.assertTrue(op + " did not complete after the monitor was released",
                finished.await(5, TimeUnit.SECONDS));
    }

    private static void invoke(AprEndpoint.AprSocketWrapper wrapper, Op op) {
        switch (op) {
        case CLOSE:
            wrapper.close();
            break;
        case REMOTE_ADDR:
            wrapper.populateRemoteAddr();
            break;
        case REMOTE_HOST:
            wrapper.populateRemoteHost();
            break;
        case REMOTE_PORT:
            wrapper.populateRemotePort();
            break;
        case LOCAL_NAME:
            wrapper.populateLocalName();
            break;
        case LOCAL_ADDR:
            wrapper.populateLocalAddr();
            break;
        case LOCAL_PORT:
            wrapper.populateLocalPort();
            break;
        default:
            throw new IllegalArgumentException(String.valueOf(op));
        }
    }
}
