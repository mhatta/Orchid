package com.subgraph.orchid.directory.downloader;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import org.junit.Test;

import com.subgraph.orchid.config.TorConfigImpl;

/**
 * While dormant the directory download loop sleeps until it is woken up,
 * instead of waking every five seconds, and checks at once on waking.
 */
public class DirectoryDormancyTest {

	@Test(timeout = 20000)
	public void testDormantLoopWaitsUntilWokenUp() throws Exception {
		final DirectoryDownloadTask task = new DirectoryDownloadTask(new TorConfigImpl(), null, null);
		task.setDormant(true);
		final CountDownLatch returned = new CountDownLatch(1);
		final Thread t = new Thread(new Runnable() {
			public void run() {
				try {
					task.waitForNextCheck();
					returned.countDown();
				} catch (InterruptedException e) {
					// fails below
				}
			}
		});
		t.start();
		assertFalse("returned while dormant", returned.await(500, TimeUnit.MILLISECONDS));
		task.setDormant(false);
		assertTrue("not woken up", returned.await(2, TimeUnit.SECONDS));
	}

	@Test(timeout = 20000)
	public void testStopInterruptsTheDormantWait() throws Exception {
		final DirectoryDownloadTask task = new DirectoryDownloadTask(new TorConfigImpl(), null, null);
		task.setDormant(true);
		final CountDownLatch interrupted = new CountDownLatch(1);
		final Thread t = new Thread(new Runnable() {
			public void run() {
				try {
					task.waitForNextCheck();
				} catch (InterruptedException e) {
					interrupted.countDown();
				}
			}
		});
		t.start();
		Thread.sleep(200);
		task.stop();
		t.interrupt();
		assertTrue(interrupted.await(2, TimeUnit.SECONDS));
	}

	@Test
	public void testDownloaderRemembersDormancyBeforeStart() {
		final DirectoryDownloaderImpl d = new DirectoryDownloaderImpl(new TorConfigImpl(), null);
		d.setDormant(true);
		assertTrue(d.isDormant());
		d.setDormant(false);
		assertFalse(d.isDormant());
	}

	/* 3.1.1: a finished download ends the five-second wait at once (the first start is faster). */
	@Test(timeout = 20000)
	public void testAFinishedDownloadEndsTheWait() throws Exception {
		final DirectoryDownloadTask task = new DirectoryDownloadTask(new TorConfigImpl(), null, null);
		final CountDownLatch returned = new CountDownLatch(1);
		final Thread t = new Thread(new Runnable() {
			public void run() {
				try {
					task.waitForNextCheck();
					returned.countDown();
				} catch (InterruptedException e) {
					// fails below
				}
			}
		});
		final long start = System.nanoTime();
		t.start();
		Thread.sleep(200);
		task.requestCheck();
		assertTrue("not woken up", returned.await(2, TimeUnit.SECONDS));
		assertTrue((System.nanoTime() - start) / 1000000 < 4000);
	}

	/* A download that finishes before the loop waits is not missed. */
	@Test(timeout = 20000)
	public void testARequestBeforeTheWaitIsKept() throws Exception {
		final DirectoryDownloadTask task = new DirectoryDownloadTask(new TorConfigImpl(), null, null);
		task.requestCheck();
		final long start = System.nanoTime();
		task.waitForNextCheck();
		assertTrue((System.nanoTime() - start) / 1000000 < 1000);
		// Only once: the next wait is the usual one (cut short here by a second request).
		final CountDownLatch returned = new CountDownLatch(1);
		final Thread t = new Thread(new Runnable() {
			public void run() {
				try {
					task.waitForNextCheck();
					returned.countDown();
				} catch (InterruptedException e) {
					// fails below
				}
			}
		});
		t.start();
		assertFalse(returned.await(500, TimeUnit.MILLISECONDS));
		task.requestCheck();
		assertTrue(returned.await(2, TimeUnit.SECONDS));
	}

	/* While dormant, a finished download does not wake the loop. */
	@Test(timeout = 20000)
	public void testDormancyIgnoresRequests() throws Exception {
		final DirectoryDownloadTask task = new DirectoryDownloadTask(new TorConfigImpl(), null, null);
		task.setDormant(true);
		final CountDownLatch returned = new CountDownLatch(1);
		final Thread t = new Thread(new Runnable() {
			public void run() {
				try {
					task.waitForNextCheck();
					returned.countDown();
				} catch (InterruptedException e) {
					// fails below
				}
			}
		});
		t.start();
		task.requestCheck();
		assertFalse("woken up while dormant", returned.await(500, TimeUnit.MILLISECONDS));
		task.setDormant(false);
		assertTrue(returned.await(2, TimeUnit.SECONDS));
	}
}
