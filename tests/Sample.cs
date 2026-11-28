// Test program used by CI: compiled with csc, decompiled, then the output is recompiled.
using System;
using System.Collections.Generic;
using System.Text;

namespace SampleApp
{
    public enum Color { Red, Green = 5, Blue }

    [Flags]
    public enum Perms : byte { None = 0, Read = 1, Write = 2 }

    public interface IShape
    {
        double Area();
        string Name { get; }
    }

    public delegate int Combiner(int a, int b);

    public abstract class Shape : IShape
    {
        public abstract double Area();
        public virtual string Name { get { return "shape"; } }
        public override string ToString() { return Name + " with area " + Area(); }
    }

    public sealed class Circle : Shape
    {
        public const double Pi2 = 6.283185307179586;
        private readonly double radius;
        public Circle(double r) { radius = r; }
        public override double Area() { return Math.PI * radius * radius; }
        public override string Name { get { return "circle"; } }
    }

    public class Counter
    {
        private static int instances;
        public int Value { get; set; }
        public event EventHandler Changed;
        public Counter() { instances++; }

        public void Increment()
        {
            Value = Value + 1;
            if (Changed != null) Changed(this, EventArgs.Empty);
        }

        public static int Instances { get { return instances; } }
    }

    public struct Point
    {
        public int X, Y;
        public Point(int x, int y) { X = x; Y = y; }
        public int LengthSquared() { return X * X + Y * Y; }
    }

    public static class Program
    {
        static int Fib(int n)
        {
            if (n < 2) return n;
            return Fib(n - 1) + Fib(n - 2);
        }

        static string Classify(int x)
        {
            if (x < 0) return "negative";
            else if (x == 0) return "zero";
            else if (x < 10) return "small";
            return "large";
        }

        static int SumTo(int n)
        {
            int total = 0;
            for (int i = 1; i <= n; i++) total += i;
            return total;
        }

        static int Loops(int[] data)
        {
            int count = 0, i = 0;
            while (i < data.Length)
            {
                if (data[i] % 2 == 0) count++;
                i++;
            }
            do { count--; } while (count > 100);
            return count;
        }

        static string DayName(int d)
        {
            switch (d)
            {
                case 0: return "Sun";
                case 1: return "Mon";
                case 2: return "Tue";
                default: return "?";
            }
        }

        static int SafeDivide(int a, int b)
        {
            try
            {
                return a / b;
            }
            catch (DivideByZeroException ex)
            {
                Console.WriteLine("error: " + ex.Message);
                return 0;
            }
            finally
            {
                Console.WriteLine("divide done");
            }
        }

        static void Swap(ref int a, ref int b) { int t = a; a = b; b = t; }

        static bool TryParsePositive(string s, out int value)
        {
            if (int.TryParse(s, out value) && value > 0) return true;
            value = 0;
            return false;
        }

        static string Describe(object o)
        {
            if (o is string) return "string";
            Circle c = o as Circle;
            if (c != null) return "circle " + c.Area();
            return o == null ? "null" : o.GetType().Name;
        }

        public static int Main(string[] args)
        {
            int[] primes = new int[] { 2, 3, 5, 7, 11, 13 };
            string[] words = new string[] { "alpha", "beta" };
            var list = new List<string>();
            foreach (var w in words) list.Add(w.ToUpper());
            var sb = new StringBuilder();
            for (int i = 0; i < primes.Length; i++) sb.Append(primes[i]).Append(',');
            Console.WriteLine(sb.ToString());
            Console.WriteLine(Fib(10));
            Console.WriteLine(Classify(5) + " " + Classify(-3));
            Console.WriteLine(SumTo(100));
            Console.WriteLine(Loops(primes));
            Console.WriteLine(DayName(1));
            Console.WriteLine(SafeDivide(10, 0));
            int x = 1, y = 2;
            Swap(ref x, ref y);
            int parsed;
            bool ok = TryParsePositive("42", out parsed);
            Console.WriteLine(x + " " + y + " " + ok + " " + parsed);
            IShape s = new Circle(2.0);
            Console.WriteLine(s.Name + " " + s.Area());
            Combiner add = delegate(int a, int b) { return a + b; };
            Console.WriteLine(add(3, 4));
            var counter = new Counter();
            counter.Changed += delegate { Console.WriteLine("changed"); };
            counter.Increment();
            Console.WriteLine(counter.Value + " " + Counter.Instances);
            var p = new Point(3, 4);
            Console.WriteLine(p.LengthSquared());
            Console.WriteLine(Describe("hi") + " " + Describe(new Circle(1)) + " " + Describe(null));
            Color col = Color.Blue;
            Perms perms = Perms.Read | Perms.Write;
            Console.WriteLine(col + " " + perms + " " + list.Count + " " + list[0]);
            long big = 1L << 40;
            double half = 1.5;
            char ch = 'Z';
            Console.WriteLine(big + " " + half + " " + ch);
            return 0;
        }
    }
}
