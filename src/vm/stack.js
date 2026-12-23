
export class Stack {
  constructor(maxSize = 10000) {
    this.values = [];
    this.maxSize = maxSize;
  }

  push(value) {
    if (this.values.length >= this.maxSize) {
      throw new Error("Stack limit exceeded");
    }

    this.values.push(value);
  }

  pop() {
    if (this.values.length === 0) {
      throw new Error("Stack underflow");
    }

    return this.values.pop();
  }

  peek() {
    if (!this.values.length) {
      throw new Error("Stack is empty");
    }

    return this.values[this.values.length - 1];
  }

  get size() {
    return this.values.length;
  }

  clear() {
    this.values.length = 0;
  }
}
