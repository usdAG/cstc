package de.usd.cstchef.view.ui;

import java.awt.Color;
import java.awt.Component;
import java.awt.Graphics;
import java.awt.image.BufferedImage;
import java.net.URL;

import javax.swing.ImageIcon;
import javax.swing.UIManager;

/** Colors and monochrome icons derived from the host's active Swing theme. */
public final class ThemeColors {
    private ThemeColors() {
    }

    public static Color panelBackground() {
        Color color = UIManager.getColor("Panel.background");
        return color != null ? color : new Color(238, 238, 238);
    }

    public static boolean isDark() {
        return isDark(panelBackground());
    }

    private static boolean isDark(Color color) {
        return color.getRed() * 0.2126 + color.getGreen() * 0.7152 + color.getBlue() * 0.0722 < 128;
    }

    public static Color border() {
        return isDark() ? new Color(130, 130, 130) : new Color(100, 100, 100);
    }

    public static Color warning() {
        return isDark() ? new Color(255, 150, 150) : new Color(160, 35, 35);
    }

    public static Color operationBackground(boolean disabled, boolean error, boolean breakpoint) {
        if (disabled) return isDark() ? new Color(58, 58, 58) : new Color(223, 223, 223);
        if (error) return isDark() ? new Color(100, 40, 45) : new Color(255, 190, 195);
        if (breakpoint) return isDark() ? new Color(75, 45, 45) : new Color(242, 222, 222);
        return isDark() ? new Color(35, 65, 40) : new Color(223, 240, 216);
    }

    public static Color operationForeground(boolean disabled, boolean error, boolean breakpoint) {
        if (disabled) return isDark() ? new Color(195, 195, 195) : new Color(85, 85, 85);
        if (error || breakpoint) return isDark() ? new Color(255, 185, 185) : new Color(130, 35, 35);
        return isDark() ? new Color(180, 225, 180) : new Color(45, 105, 45);
    }

    public static Color tabBackground(boolean outgoing, boolean incoming) {
        if (!outgoing && !incoming) return panelBackground();
        Color base = panelBackground();
        Color tint = outgoing ? new Color(0, 200, 200) : new Color(255, 95, 31);
        return new Color((base.getRed() * 4 + tint.getRed()) / 5,
                (base.getGreen() * 4 + tint.getGreen()) / 5,
                (base.getBlue() * 4 + tint.getBlue()) / 5);
    }

    public static ImageIcon icon(URL resource) {
        return new ImageIcon(resource) {
            private final BufferedImage darkImage = createDarkImage(this);

            @Override
            public synchronized void paintIcon(Component component, Graphics graphics, int x, int y) {
                Component surface = component;
                while (surface != null && (!(surface instanceof javax.swing.JComponent)
                        || !((javax.swing.JComponent) surface).isOpaque())) {
                    surface = surface.getParent();
                }
                Color background = surface != null ? surface.getBackground() : panelBackground();
                if (background != null && isDark(background)) {
                    graphics.drawImage(darkImage, x, y, component);
                } else {
                    super.paintIcon(component, graphics, x, y);
                }
            }
        };
    }

    private static BufferedImage createDarkImage(ImageIcon icon) {
        BufferedImage image = new BufferedImage(icon.getIconWidth(), icon.getIconHeight(), BufferedImage.TYPE_INT_ARGB);
        Graphics graphics = image.getGraphics();
        graphics.drawImage(icon.getImage(), 0, 0, null);
        graphics.dispose();
        for (int y = 0; y < image.getHeight(); y++) {
            for (int x = 0; x < image.getWidth(); x++) {
                Color pixel = new Color(image.getRGB(x, y), true);
                int max = Math.max(pixel.getRed(), Math.max(pixel.getGreen(), pixel.getBlue()));
                int min = Math.min(pixel.getRed(), Math.min(pixel.getGreen(), pixel.getBlue()));
                // Preserve colored status accents and the source alpha/antialiasing.
                if (max - min < 20) {
                    image.setRGB(x, y, new Color(255 - pixel.getRed(), 255 - pixel.getGreen(),
                            255 - pixel.getBlue(), pixel.getAlpha()).getRGB());
                }
            }
        }
        return image;
    }
}