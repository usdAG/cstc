package burp;

import static org.junit.Assert.*;

import java.awt.event.ActionEvent;
import java.util.TimerTask;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import javax.swing.SwingUtilities;
import javax.swing.Timer;

import org.junit.Test;

public class BackgroundResourcesTest {
    @Test
    public void oneShotSwingTimerRunsOnEdtAndStopsAfterCallback() throws Exception {
        try (BackgroundResources resources = new BackgroundResources()) {
            CountDownLatch fired = new CountDownLatch(1);
            AtomicInteger edtCalls = new AtomicInteger();
            Timer timer = resources.createSwingTimer(10, event -> {
                if (SwingUtilities.isEventDispatchThread()) {
                    edtCalls.incrementAndGet();
                }
                fired.countDown();
            });
            SwingUtilities.invokeAndWait(() -> {
                timer.setRepeats(false);
                timer.restart();
            });

            assertTrue(fired.await(5, TimeUnit.SECONDS));
            SwingUtilities.invokeAndWait(() -> assertFalse(timer.isRunning()));
            assertEquals(1, edtCalls.get());
        }
    }

    @Test
    public void unloadStopsTimersAndPreventsRestartsAndQueuedCallbacks() throws Exception {
        try (BackgroundResources resources = new BackgroundResources()) {
            AtomicInteger calls = new AtomicInteger();
            Timer timer = resources.createSwingTimer(60000, event -> calls.incrementAndGet());
            SwingUtilities.invokeAndWait(timer::start);
            assertTrue(timer.isRunning());

            resources.close();
            resources.close();
            SwingUtilities.invokeAndWait(() -> {
                timer.start();
                timer.restart();
                timer.getActionListeners()[0].actionPerformed(new ActionEvent(timer, 0, "queued"));
                Timer lateTimer = resources.createSwingTimer(10, event -> calls.incrementAndGet());
                lateTimer.start();
                assertFalse(lateTimer.isRunning());
            });
            assertFalse(timer.isRunning());
            assertEquals(0, calls.get());
        }
    }

    @Test
    public void unloadCancelsJavaTimerAndIgnoresLateScheduling() {
        try (BackgroundResources resources = new BackgroundResources()) {
            java.util.Timer timer = resources.createTimer("CSTC Test Timer");
            TimerTask task = new TimerTask() {
                @Override
                public void run() {
                    fail("Canceled timer must not run.");
                }
            };
            resources.schedule(timer, task, 60000);
            resources.close();
            resources.schedule(timer, task, 60000);
            try {
                timer.schedule(task, 60000);
                fail("Timer should be canceled.");
            } catch (IllegalStateException expected) {
                // java.util.Timer rejects scheduling after cancellation.
            }
        }
    }

    @Test
    public void unloadCancelsRunningAndQueuedTasksAndShutsDownAllExecutors() throws Exception {
        try (BackgroundResources resources = new BackgroundResources()) {
            ExecutorService executor = resources.createExecutor("CSTC Test Request");
            ExecutorService uiExecutor = resources.getUiBakeExecutor();
            assertSame(uiExecutor, resources.getUiBakeExecutor());
            CountDownLatch started = new CountDownLatch(1);
            CountDownLatch interrupted = new CountDownLatch(1);
            Future<?> running = resources.submit(executor, () -> {
                started.countDown();
                try {
                    new CountDownLatch(1).await();
                } catch (InterruptedException e) {
                    interrupted.countDown();
                    Thread.currentThread().interrupt();
                }
                return null;
            });
            assertTrue(started.await(5, TimeUnit.SECONDS));
            Future<?> queued = resources.submit(executor, () -> {
                fail("Queued task must not run after unload.");
                return null;
            });

            resources.close();
            assertTrue(running.isCancelled());
            assertTrue(queued.isCancelled());
            assertTrue(interrupted.await(5, TimeUnit.SECONDS));
            assertTrue(executor.isShutdown());
            assertTrue(uiExecutor.isShutdown());
            assertTrue(executor.awaitTermination(5, TimeUnit.SECONDS));
            assertTrue(uiExecutor.awaitTermination(5, TimeUnit.SECONDS));

            try {
                resources.createExecutor("late");
                fail("Unloaded resources must reject new executors.");
            } catch (RejectedExecutionException expected) {
                assertTrue(resources.isClosed());
            }
            try {
                resources.submit(executor, () -> null);
                fail("Unloaded resources must reject new tasks.");
            } catch (RejectedExecutionException expected) {
                assertTrue(resources.isClosed());
            }
        }
    }

    @Test
    public void completedSendExecutorCanBeReleasedAndNewLoadHasFreshResources() throws Exception {
        BackgroundResources previous = new BackgroundResources();
        ExecutorService executor = previous.createExecutor("CSTC Test Request");
        assertEquals("response", previous.submit(executor, () -> "response").get(5, TimeUnit.SECONDS));
        previous.releaseExecutor(executor);
        assertTrue(executor.isShutdown());
        previous.close();

        try (BackgroundResources next = new BackgroundResources()) {
            assertEquals("new load", next.submit(next.getUiBakeExecutor(), () -> "new load")
                    .get(5, TimeUnit.SECONDS));
        }
    }
}