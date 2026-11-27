import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Scanner;
import java.io.File;
import java.io.PrintWriter;
import java.io.IOException;

public class AffineHillCipher {
    public static void main(String[] args) throws Exception {
            // Usage: java AffineHillCipher [inputFile] [outputFile]  (defaults: input.txt, output.txt)
            String inputPath = args.length > 0 ? args[0] : "input.txt";
            String outputPath = args.length > 1 ? args[1] : "output.txt";

            Input input = Input.read(inputPath);
            RecoveredKey key = Cryptanalysis.recoverKey(input.givenPlaintext, input.givenCiphertext);

            String encrypted = Cipher.encrypt(input.newPlaintext, key);
            String decrypted = Cipher.decrypt(encrypted, key);

            write(outputPath, key, encrypted, decrypted);
    }

    private static void write(String outputPath, RecoveredKey key, String encrypted, String decrypted) throws IOException {

        PrintWriter output = new PrintWriter(outputPath);

        output.println("Key: n = " + key.blockSize + ", K = " + Arrays.deepToString(key.matrix) + ", B = " + Arrays.toString(key.shift));

        output.println();
        output.println("Encryption: " + encrypted);
        output.println();
        output.println("Decryption: " + decrypted);

        output.close();
    }
}

class Input {
    final String givenPlaintext;
    final String givenCiphertext;
    final String newPlaintext;

    private Input(String givenPlaintext, String givenCiphertext, String newPlaintext) {
        this.givenPlaintext = givenPlaintext;
        this.givenCiphertext = givenCiphertext;
        this.newPlaintext = newPlaintext;
    }

    static Input read(String filename) throws java.io.IOException {

        Scanner sc = new Scanner(new File(filename));
        StringBuilder str = new StringBuilder();

        while(sc.hasNextLine()){
            str.append(sc.nextLine()).append("\n");
        }
        sc.close();

        String text = str.toString().trim();
        String [] parts = text.split("\n\\s*\n");

        if(parts.length !=3){
            throw new IllegalArgumentException("Invalid input");
        }

        return new Input(parts[0].trim(), parts[1].trim(), parts[2].trim());
    }
}


class RecoveredKey {
    final int blockSize;
    final int[][] matrix;
    final int[] shift;
    
    RecoveredKey(int blockSize, int[][] matrix, int[] shift) {
        this.blockSize = blockSize;
        this.matrix = matrix;
        this.shift = shift;
    }
}

class Cryptanalysis {
    private static final int MAX_BLOCK_SIZE = 10;
    private static final int COMBINATION_LIMIT = 200000;

    static RecoveredKey recoverKey(String givenPlaintext, String givenCiphertext) {
        String plain = TextUtils.clean(givenPlaintext);
        String cipher = TextUtils.clean(givenCiphertext);

        int maxBlock = Math.min(MAX_BLOCK_SIZE, cipher.length());
        for (int n = 2; n <= maxBlock; n++) {
            RecoveredKey key = recoverWithBlockSize(plain, cipher, n);
            if (key != null) {
                return key;
            }
        }

        throw new IllegalStateException("Valid key not found");
    }

    private static RecoveredKey recoverWithBlockSize(String plain, String cipher, int n) {
        String paddedPlain = TextUtils.pad(plain, n);
        if (paddedPlain.length() != cipher.length()) {
            return null;
        }

        List<int[]> plainBlocks = TextUtils.toBlocks(paddedPlain, n);
        List<int[]> cipherBlocks = TextUtils.toBlocks(cipher, n);
        if (plainBlocks.size() < n + 1) {
            return null;
        }

        List<int[]> delP = differences(plainBlocks);
        List<int[]> delC = differences(cipherBlocks);

        for (int i = 0; i + n <= delP.size(); i++) {
            int[] rows = consecutiveRows(i, n);
            RecoveredKey key = recoverFromRows(plain, cipher, plainBlocks, cipherBlocks, delP, delC, rows, n);
            if (key != null) return key;
        }

        return recoverFromOtherRows(plain, cipher, plainBlocks, cipherBlocks, delP, delC, n);
    }

    private static RecoveredKey recoverFromOtherRows(String plain, String cipher, List<int[]> plainBlocks, List<int[]> cipherBlocks, List<int[]> delP, List<int[]> delC, int n) {
        int[] rows = consecutiveRows(0, n);
        nextCombination(rows, delP.size());
        int attempts = 0;

        while (attempts < COMBINATION_LIMIT) {
            RecoveredKey key = recoverFromRows(plain, cipher, plainBlocks, cipherBlocks, delP, delC, rows, n);
            if (key != null) {
                return key;
            }
            attempts++;

            if (!nextCombination(rows, delP.size())) {
                break;
            }
        }

        return null;
    }

    private static RecoveredKey recoverFromRows(String plain, String cipher, List<int[]> plainBlocks, List<int[]> cipherBlocks, List<int[]> delP, List<int[]> delC, int[] rows, int n) {
        int[][] pMat = matrixFromRows(delP, rows, n);
        int[][] cMat = matrixFromRows(delC, rows, n);
        int[][] inverse = MatrixUtils.inverse(pMat);

        if (inverse == null) return null;

        int[][] keyMatrix = MatrixUtils.multiplyMatrix(inverse, cMat);
        int[] shift = MatrixUtils.subtractVector(cipherBlocks.get(0), MatrixUtils.multiplyVector(plainBlocks.get(0), keyMatrix));

        RecoveredKey key = new RecoveredKey(n, keyMatrix, shift);
        return verify(plain, cipher, key) ? key : null;
    }

    private static boolean verify(String plain, String cipher, RecoveredKey key) {
        String encrypted = TextUtils.clean(Cipher.encrypt(plain, key));
        return encrypted.equals(cipher);
    }

    private static List<int[]> differences(List<int[]> blocks) {
        List<int[]> result = new ArrayList<>();
        for (int i = 0; i + 1 < blocks.size(); i++) {
            result.add(MatrixUtils.subtractVector(blocks.get(i), blocks.get(i + 1)));
        }
        return result;
    }

    private static int[][] matrixFromRows(List<int[]> source, int[] rows, int n) {
        int[][] matrix = new int[n][n];
        for (int i = 0; i < n; i++) {
            matrix[i] = Arrays.copyOf(source.get(rows[i]), n);
        }
        return matrix;
    }

    private static int[] consecutiveRows(int start, int n) {
        int[] rows = new int[n];
        for (int i = 0; i < n; i++) {
            rows[i] = start + i;
        }
        return rows;
    }

    private static boolean nextCombination(int[] rows, int count) {
        for (int i = rows.length - 1; i >= 0; i--) {
            int maxi = count - rows.length + i;
            if (rows[i] < maxi) {
                rows[i]++;
                for (int j = i + 1; j < rows.length; j++) {
                    rows[j] = rows[j - 1] + 1;
                }
                return true;
            }
        }
        return false;
    }
}

class Cipher {
    static String encrypt(String plaintext, RecoveredKey key) {
        String plain = TextUtils.clean(plaintext);
        String padded = TextUtils.pad(plain, key.blockSize);
        List<int[]> blocks = TextUtils.toBlocks(padded, key.blockSize);

        StringBuilder letters = new StringBuilder();
        for (int[] block : blocks) {
            int[] encryptedBlock = encryptBlock(block, key.matrix, key.shift);
            letters.append(TextUtils.fromNumbers(encryptedBlock));
        }

        return TextUtils.copyLayout(plaintext, letters.toString());
    }

    static String decrypt(String ciphertext, RecoveredKey key) {
        String cipher = TextUtils.clean(ciphertext);
        String padded = TextUtils.pad(cipher, key.blockSize);
        List<int[]> blocks = TextUtils.toBlocks(padded, key.blockSize);

        int[][] inverseKey = MatrixUtils.inverse(key.matrix);
        if (inverseKey == null) {
            throw new IllegalArgumentException("Key matrix is not invertible modulo 26.");
        }

        StringBuilder letters = new StringBuilder();
        for (int[] block : blocks) {
            int[] decryptedBlock = decryptBlock(block, inverseKey, key.shift);
            letters.append(TextUtils.fromNumbers(decryptedBlock));
        }

        return TextUtils.copyLayout(ciphertext, letters.toString());
    }

    private static int[] encryptBlock(int[] block, int[][] keyMatrix, int[] shift) {
        int[] encrypted = MatrixUtils.multiplyVector(block, keyMatrix);
        for (int i = 0; i < encrypted.length; i++) {
            encrypted[i] = MatrixUtils.mod26(encrypted[i] + shift[i]);
        }
        return encrypted;
    }

    private static int[] decryptBlock(int[] block, int[][] inverseMatrix, int[] shift) {
        int[] temp = MatrixUtils.subtractVector(block, shift);
        return MatrixUtils.multiplyVector(temp, inverseMatrix);
    }
}

class MatrixUtils {
    static int mod26(int value) {
        return ((value % 26) + 26) % 26;
    }

    static int[][] multiplyMatrix(int[][] left, int[][] right) {
        if (left.length == 0 || right.length == 0 || left[0].length != right.length) {
            throw new IllegalArgumentException("Bad matrix dimensions.");
        }

        int[][] ans = new int[left.length][right[0].length];
        for (int row = 0; row < ans.length; row++) {
            for (int col = 0; col < ans[row].length; col++) {
                int sum = 0;
                for (int k = 0; k < right.length; k++) {
                    sum += left[row][k] * right[k][col];
                }
                ans[row][col] = mod26(sum);
            }
        }
        return ans;
    }

    static int[] multiplyVector(int[] vector, int[][] matrix) {
        int n = vector.length;
        int[] ans = new int[n];

        for (int col = 0; col < n; col++) {
            int total = 0;
            for (int row = 0; row < n; row++) {
                total += vector[row] * matrix[row][col];
            }
            ans[col] = mod26(total);
        }
        return ans;
    }

    static int[] subtractVector(int[] left, int[] right) {
        if (left.length != right.length) {
            throw new IllegalArgumentException("Vector lengths do not match.");
        }

        int[] ans = new int[left.length];
        for (int i = 0; i < left.length; i++) {
            ans[i] = mod26(left[i] - right[i]);
        }
        return ans;
    }

    static int[][] inverse(int[][] matrix) {
        int n = matrix.length;
        int[][] augmented = new int[n][2 * n];

        for (int row = 0; row < n; row++) {
            for (int col = 0; col < n; col++) {
                augmented[row][col] = mod26(matrix[row][col]);
            }
            augmented[row][n + row] = 1;
        }

        for (int col = 0; col < n; col++) {
            int pivotRow = -1;
            for (int row = col; row < n; row++) {
                if (augmented[row][col] != 0 && gcd(augmented[row][col], 26) == 1) {
                    pivotRow = row;
                    break;
                }
            }

            if (pivotRow < 0) {
                return null;
            }

            if (pivotRow != col) {
                swapRows(augmented, pivotRow, col);
            }

            int pivot = augmented[col][col];
            int inversePivot = modInverse(pivot, 26);
            for (int c = col; c < 2 * n; c++) {
                augmented[col][c] = mod26(augmented[col][c] * inversePivot);
            }

            for (int row = 0; row < n; row++) {
                if (row == col) {
                    continue;
                }
                int factor = augmented[row][col];
                if (factor != 0) {
                    for (int c = col; c < 2 * n; c++) {
                        augmented[row][c] = mod26(augmented[row][c] - factor * augmented[col][c]);
                    }
                }
            }
        }

        int[][] inverse = new int[n][n];
        for (int row = 0; row < n; row++) {
            for (int col = 0; col < n; col++) {
                inverse[row][col] = augmented[row][n + col];
            }
        }
        return inverse;
    }

    private static void swapRows(int[][] matrix, int row1, int row2) {
        int[] temp = matrix[row1];
        matrix[row1] = matrix[row2];
        matrix[row2] = temp;
    }

    private static int gcd(int a, int b) {
        a = Math.abs(a);
        b = Math.abs(b);
        while (b != 0) {
            int temp = a % b;
            a = b;
            b = temp;
        }
        return a;
    }

    private static int modInverse(int value, int modulus) {
        value = mod26(value);
        for (int i = 1; i < modulus; i++) {
            if ((value * i) % modulus == 1) {
                return i;
            }
        }
        throw new IllegalArgumentException("No modular inverse exists.");
    }
}

class TextUtils {
    static String clean(String text) {
        StringBuilder clean = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = Character.toUpperCase(text.charAt(i));
            if (c >= 'A' && c <= 'Z') {
                clean.append(c);
            }
        }
        return clean.toString();
    }

    static String pad(String text, int blockSize) {
        int len = text.length();
        int rem = len % blockSize;
        if(rem == 0) return text;

        int blockIdx = len / blockSize;
        StringBuilder padding = new StringBuilder(text);
        for (int i = rem; i < blockSize; i++) {
            int padIndex = (len + blockIdx + i) % 26;
            padding.append((char) ('A' + padIndex));
        }
        return padding.toString();
    }

    static List<int[]> toBlocks(String text, int blockSize) {
        List<int[]> blocks = new ArrayList<>();
        for (int i = 0; i < text.length(); i += blockSize) {
            int[] block = new int[blockSize];
            for (int j = 0; j < blockSize; j++) {
                block[j] = text.charAt(i + j) - 'A';
            }
            blocks.add(block);
        }
        return blocks;
    }

    static String fromNumbers(int[] numbers) {
        StringBuilder text = new StringBuilder(numbers.length);
        for (int number : numbers) {
            text.append((char) ('A' + MatrixUtils.mod26(number)));
        }
        return text.toString();
    }

    static String copyLayout(String template, String letters) {
        StringBuilder result = new StringBuilder(Math.max(template.length(), letters.length()));
        int idx = 0;
        int pos = -1;

        for (int i = 0; i < template.length(); i++) {
            char original = template.charAt(i);
            if (isEngLetter(original)) {
                result.append(letters.charAt(idx++));
                pos = result.length();
            } else {
                result.append(original);
            }
        }

        if (idx < letters.length()) {
            String extra = letters.substring(idx);
            if (pos < 0) {
                result.append(extra);
            } else {
                result.insert(pos, extra);
            }
        }

        return result.toString();
    }

    private static boolean isEngLetter(char c) {
        char upper = Character.toUpperCase(c);
        return upper >= 'A' && upper <= 'Z';
    }
}
