package burp;

import java.awt.event.ActionListener;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.FutureTask;
import java.util.concurrent.RejectedExecutionException;

import javax.swing.Timer;

/** Owns background resources for one extension load. */
public final class BackgroundResources implements AutoCloseable {
    // Inactive timers must not retain removed panels or replaced debounce timers.
    private final Set<Timer> swingTimers = Collections.newSetFromMap(new WeakHashMap<>());
    private final Set<java.util.Timer> timers = new HashSet<>();
    private final Set<ExecutorService> executors = new HashSet<>();
    private final Set<Future<?>> tasks = new HashSet<>();
    private ExecutorService uiBakeExecutor;
    private volatile boolean closed;

    public boolean isClosed() {
        return closed;
    }

    public synchronized Timer createSwingTimer(int delay, ActionListener listener) {
        Timer timer = new Timer(delay, event -> {
            if (!closed) {
                listener.actionPerformed(event);
            }
        }) {
            @Override
            public void start() {
                synchronized (BackgroundResources.this) {
                    if (!closed) {
                        super.start();
                    }
                }
            }

            @Override
            public void restart() {
                synchronized (BackgroundResources.this) {
                    if (!closed) {
                        super.restart();
                    }
                }
            }
        };
        if (!closed) {
            swingTimers.add(timer);
        }
        return timer;
    }

    public synchronized java.util.Timer createTimer(String name) {
        java.util.Timer timer = new java.util.Timer(name, true);
        if (closed) {
            timer.cancel();
        } else {
            timers.add(timer);
        }
        return timer;
    }

    public synchronized void schedule(java.util.Timer timer, java.util.TimerTask task, long delay) {
        if (!closed) {
            timer.schedule(task, delay);
        }
    }

    public synchronized ExecutorService createExecutor(String name) {
        if (closed) {
            throw new RejectedExecutionException("CSTC has been unloaded.");
        }
        ExecutorService executor = Executors.newSingleThreadExecutor(runnable -> {
            Thread thread = new Thread(runnable, name);
            thread.setDaemon(true);
            return thread;
        });
        executors.add(executor);
        return executor;
    }

    public synchronized ExecutorService getUiBakeExecutor() {
        if (uiBakeExecutor == null) {
            uiBakeExecutor = createExecutor("CSTC UI Bake");
        }
        return uiBakeExecutor;
    }

    public synchronized <T> Future<T> submit(ExecutorService executor, Callable<T> callable) {
        if (closed) {
            throw new RejectedExecutionException("CSTC has been unloaded.");
        }
        FutureTask<T> task = new FutureTask<>(callable) {
            @Override
            protected void done() {
                synchronized (BackgroundResources.this) {
                    tasks.remove(this);
                }
            }
        };
        tasks.add(task);
        try {
            executor.execute(task);
        } catch (RuntimeException e) {
            task.cancel(true);
            throw e;
        }
        return task;
    }

    public synchronized void releaseExecutor(ExecutorService executor) {
        executor.shutdownNow();
        executors.remove(executor);
    }

    @Override
    public synchronized void close() {
        if (closed) {
            return;
        }
        closed = true;
        swingTimers.forEach(Timer::stop);
        timers.forEach(java.util.Timer::cancel);
        // Cancel futures too, releasing callers waiting on get() and queued work.
        for (Future<?> task : new ArrayList<>(tasks)) {
            task.cancel(true);
        }
        executors.forEach(ExecutorService::shutdownNow);
        swingTimers.clear();
        timers.clear();
        tasks.clear();
        executors.clear();
    }
}