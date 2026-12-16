import java.awt.image.BufferedImage;
import java.io.File;
import javax.imageio.*;
import javax.imageio.stream.FileImageOutputStream;

// Writes the two pictures the avatar_v1 tests read, small.jpg and large.jpg,
// into the directory given: a gradient with a disc, encoded by the JDK's
// JPEG writer, one baseline and one progressive. The test runs this file
// itself (`java Gen.java <directory>`); the pictures are not kept in git.
public class Gen {
    static void write(int side, boolean progressive, float quality, String path) throws Exception {
        BufferedImage image = new BufferedImage(side, side, BufferedImage.TYPE_INT_RGB);
        for (int y = 0; y < side; y++)
            for (int x = 0; x < side; x++) {
                double dx = (x - side / 2.0) / side, dy = (y - side / 2.0) / side;
                int inside = dx * dx + dy * dy < 0.12 ? 1 : 0;
                int r = 40 + 180 * x / side, g = 60 + 120 * y / side, b = 90 + 100 * inside;
                image.setRGB(x, y, (r << 16) | (g << 8) | b);
            }
        ImageWriter writer = ImageIO.getImageWritersByFormatName("jpeg").next();
        ImageWriteParam param = writer.getDefaultWriteParam();
        param.setCompressionMode(ImageWriteParam.MODE_EXPLICIT);
        param.setCompressionQuality(quality);
        param.setProgressiveMode(progressive ? ImageWriteParam.MODE_DEFAULT : ImageWriteParam.MODE_DISABLED);
        // The stream writes from the start of an existing file without
        // cutting it, so a longer file of an earlier run goes first.
        File file = new File(path);
        file.delete();
        try (FileImageOutputStream out = new FileImageOutputStream(file)) {
            writer.setOutput(out);
            writer.write(null, new IIOImage(image, null, null), param);
        }
    }
    public static void main(String[] a) throws Exception {
        write(192, false, 0.8f, a[0] + "/small.jpg");
        write(512, true, 0.8f, a[0] + "/large.jpg");
    }
}
