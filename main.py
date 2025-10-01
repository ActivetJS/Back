import os
from datetime import datetime, timedelta
from typing import List, Optional
import uvicorn
from passlib.hash import bcrypt
from jose import jwt, JWTError
from fastapi import Depends, FastAPI, HTTPException, Query, status, Response, Request
from pydantic import BaseModel, EmailStr, NaiveDatetime
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    Numeric,
    String,
    func,
    select,
    text,
    Enum
)
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import declarative_base, relationship, selectinload, sessionmaker
from sqlalchemy.dialects.postgresql import ENUM

# Настройки приложения
ACSESS_COOKIE_NAME = "access_token_cookie"
DATABASE_URL = os.getenv("DATABASE_URL", "postgresql+asyncpg://Earl:123@localhost:5432/zoo_shop")
SECRET_KEY = os.getenv("SECRET_KEY", "09d25e094faa6ca2556c818166b7a9563b93f7099f6f0f4caa6cf63b88e8d3e7")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

app = FastAPI(
    title="ZooShop API",
    description="Backend для зоомагазина с аутентификацией и админ-панелью",
)

# Настройка базы данных
engine = create_async_engine(DATABASE_URL)
async_session = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
Base = declarative_base()

category_enum = ENUM(
    "Прочее", "Аксессуары", "Игрушки", "Корма", "Животные", 
    name="category_enum",
    create_type=True
)

order_status_enum = ENUM(
    "оплачен", "в обработке", "доставлен", "отменён", "в корзине", 
    name="order_status", 
    create_type=True
)

# Модели базы данных
class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, unique=True, index=True)
    username = Column(String, unique=True, index=True)
    password = Column(String)
    is_admin = Column(Boolean, default=False)
    orders = relationship("Order", back_populates="user")

class OrderItemOut(BaseModel):
    id: int
    order_id: int
    product_id: int
    quantity: int
    
    class Config:
        from_attributes = True


class Product(Base):
    __tablename__ = "products"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, index=True)
    description = Column(String)
    price = Column(Numeric(10, 2))
    category = Column(category_enum, default="Прочее")
    is_animal = Column(Boolean, default=False)
    stock = Column(Integer, default=0)
    order_items = relationship("OrderItem", back_populates="product")

class OrderItem(Base):
    __tablename__ = "order_items"
    id = Column(Integer, primary_key=True, index=True)
    order_id = Column(Integer, ForeignKey("orders.id"))
    product_id = Column(Integer, ForeignKey("products.id"))
    quantity = Column(Integer, default=1)
    product = relationship("Product", back_populates="order_items")
    order = relationship("Order", back_populates="items")

class Order(Base):
    __tablename__ = "orders"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    created_at = Column(DateTime(timezone=False), default=datetime.utcnow)
    status = Column(order_status_enum, default="в корзине")
    contact_info = Column(String)
    user = relationship("User", back_populates="orders")
    items = relationship("OrderItem", back_populates="order")

# Pydantic схемы
class UserCreate(BaseModel):
    email: EmailStr
    username: str
    password: str

class UserOut(BaseModel):
    id: int
    email: EmailStr
    username: str
    is_admin: bool

    class Config:
        from_attributes = True

class ProductCreate(BaseModel):
    name: str
    description: str
    price: float
    category: str
    is_animal: bool
    stock: int

class ProductOut(ProductCreate):
    id: int

    class Config:
        from_attributes = True

class OrderItemCreate(BaseModel):
    product_id: int
    quantity: int

class OrderCreate(BaseModel):
    contact_info: str
    items: List[OrderItemCreate]

class OrderOut(BaseModel):
    id: int
    user_id: int
    created_at: datetime
    status: str
    contact_info: str
    items: List[OrderItemOut]
    
    class Config:
        from_attributes = True

class StatsRequest(BaseModel):
    start_date: NaiveDatetime
    end_date: NaiveDatetime
    category: Optional[str] = None
    product_id: Optional[int] = None

class StatsResponse(BaseModel):
    total_quantity: int
    total_revenue: float
    average_order_value: float

async def get_db():
    async with async_session() as session:
        yield session

def create_access_token(data: dict, expires_delta: timedelta = None):
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def decode_token(token: str):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.JWTError as e:
        raise HTTPException(status_code=401, detail=f"Invalid token: {str(e)}")

async def get_current_user(
    request: Request,
    db: AsyncSession = Depends(get_db)
) -> User:
    token = request.cookies.get(ACSESS_COOKIE_NAME)
    if not token:
        raise HTTPException(status_code=401, detail="Not authenticated")
    
    try:
        payload = decode_token(token)
        user_id = payload.get("sub")
        if not user_id:
            raise HTTPException(status_code=401, detail="Invalid token payload")
        
        # Проверка типа user_id Invalid user ID format
        if isinstance(user_id, str) and user_id.isdigit():
            user_id = int(user_id)
        elif not isinstance(user_id, int):
            raise HTTPException(status_code=401, detail="Invalid user ID format")
        
        result = await db.execute(select(User).filter(User.id == user_id))
        user = result.scalars().first()
        
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
        return user
        
    except HTTPException as he:
        raise he
    except Exception as e:
        raise HTTPException(status_code=401, detail=f"Authentication failed: {str(e)}")

# Роуты аутентификации
@app.post("/register", response_model=UserOut, summary="Регистрация", tags=["Общие функции"])
async def register(user: UserCreate, db: AsyncSession = Depends(get_db)):
    existing_user = await db.execute(select(User).filter(User.email == user.email))
    if existing_user.scalars().first():
        raise HTTPException(status_code=400, detail="Email already registered")

    # Хеш пасса
    hashed_password = bcrypt.hash(user.password)

    new_user = User(
        email=user.email,
        username=user.username,
        password=hashed_password,
        is_admin=False
    )
    db.add(new_user)
    await db.commit()
    await db.refresh(new_user)
    return new_user

@app.post("/login", summary="Логин", tags=["Общие функции"])
async def login(
    username: str, 
    password: str, 
    response: Response, 
    db: AsyncSession = Depends(get_db)
):
    result = await db.execute(select(User).filter(User.username == username))
    user = result.scalars().first()
    if not user or not bcrypt.verify(password, user.password):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    access_token = create_access_token({"sub": str(user.id)})
    response.set_cookie(
        key=ACSESS_COOKIE_NAME,
        value=access_token,
        httponly=True,
        max_age=ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        samesite="lax"
    )
    return {"access_token": access_token, "token_type": "bearer"}

@app.post("/logout", summary="Выйти", tags=["Общие функции"])
async def logout(response: Response):
    response.delete_cookie(ACSESS_COOKIE_NAME)
    return {"message": "Successfully logged out"}

# ТОВАР
@app.post("/products", response_model=ProductOut, summary="Создать товар", tags=["Администратору"])
async def create_product(
    product: ProductCreate,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    if not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Only admins can create products")
    
    new_product = Product(**product.dict())
    db.add(new_product)
    await db.commit()
    await db.refresh(new_product)
    return new_product

@app.get("/products", response_model=List[ProductOut], summary="Товар с фильтрами", tags=["Клиенту"])
async def get_products(
    category: Optional[str] = Query(None),
    name: Optional[str] = Query(None),
    min_price: Optional[float] = Query(None),
    max_price: Optional[float] = Query(None),
    in_stock: Optional[bool] = Query(None),
    db: AsyncSession = Depends(get_db)
):
    query = select(Product)
    
    if category:
        query = query.filter(Product.category == category)
    if name:
        query = query.filter(Product.name.ilike(f"%{name}%"))
    if min_price is not None:
        query = query.filter(Product.price >= min_price)
    if max_price is not None:
        query = query.filter(Product.price <= max_price)
    if in_stock is not None:
        if in_stock:
            query = query.filter(Product.stock > 0)
        else:
            query = query.filter(Product.stock <= 0)
    
    result = await db.execute(query)
    return result.scalars().all()

@app.put("/products/{product_id}", response_model=ProductOut, summary="Обновить карточку товара", tags=["Администратору"])
async def update_product(
    product_id: int,
    product: ProductCreate,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    if not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Only admins can update products")
    
    result = await db.execute(select(Product).filter(Product.id == product_id))
    db_product = result.scalars().first()
    if not db_product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    for key, value in product.dict().items():
        setattr(db_product, key, value)
    
    await db.commit()
    await db.refresh(db_product)
    return db_product

@app.delete("/products/{product_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Удалить товар", tags=["Администратору"])
async def delete_product(
    product_id: int,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    if not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Only admins can delete products")
    
    result = await db.execute(select(Product).filter(Product.id == product_id))
    product = result.scalars().first()
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    await db.delete(product)
    await db.commit()

# Роуты корзины и заказов
@app.post("/orders", response_model=OrderOut, status_code=status.HTTP_201_CREATED, summary="Сделать заказ", tags=["Клиенту"])
async def create_order(
    order: OrderCreate,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    # Проверка наличия товаров
    for item in order.items:
        result = await db.execute(select(Product).filter(Product.id == item.product_id))
        product = result.scalars().first()
        if not product:
            raise HTTPException(status_code=404, detail=f"Product {item.product_id} not found")
        if product.stock < item.quantity:
            raise HTTPException(
                status_code=400,
                detail=f"Not enough stock for product {product.name}"
            )
    
    # Создание заказа
    new_order = Order(
        user_id=current_user.id,
        contact_info=order.contact_info,
        status="оплачен"
    )
    db.add(new_order)
    await db.commit()
    await db.refresh(new_order)
    
    # Добавление товаров в заказ
    for item in order.items:
        order_item = OrderItem(
            order_id=new_order.id,
            product_id=item.product_id,
            quantity=item.quantity
        )
        db.add(order_item)
        
        # Обновление остатков
        result = await db.execute(select(Product).filter(Product.id == item.product_id))
        product = result.scalars().first()
        product.stock -= item.quantity
    
    await db.commit()
    
    result = await db.execute(
        select(Order)
        .options(selectinload(Order.items))
        .filter(Order.id == new_order.id)
    )
    order_with_items = result.scalars().first()
    
    return OrderOut.from_orm(order_with_items)

@app.get("/orders", response_model=List[OrderOut],  summary="Просмотр заказов", tags=["Клиенту"])
async def get_user_orders(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    result = await db.execute(
        select(Order)
        .options(selectinload(Order.items))
        .filter(Order.user_id == current_user.id)
    )
    orders = result.scalars().all()
    
    return [OrderOut.from_orm(order) for order in orders]

@app.put("/orders/{order_id}", response_model=OrderOut, summary="Обновить статус заказа", tags=["Администратору"])
async def update_order_status(
    order_id: int,
    status: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    if not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Only admins can update orders")
    
    result = await db.execute(select(Order).filter(Order.id == order_id))
    order = result.scalars().first()
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")
    
    valid_statuses = ["оплачен", "в обработке", "доставлен", "отменён"]
    if status not in valid_statuses:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid status. Valid options: {', '.join(valid_statuses)}"
        )
    
    order.status = status
    await db.commit()
    await db.refresh(order)
    return order

# Роуты статистики
#{
#  "start_date": "2025-06-21 22:49:17.966675",
#  "end_date": "2025-07-21 22:59:17.966675",
#  "product_id": 3
#}
@app.post("/stats", response_model=StatsResponse, summary="Статистика продаж", tags=["Администратору"])
async def get_sales_stats(
    request: StatsRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    start_date_naive = request.start_date.replace(tzinfo=None)
    end_date_naive = request.end_date.replace(tzinfo=None)

    if not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Only admins can view stats")
    
    # SQL-запрос с параметрами
    base_query = """
        SELECT 
            COALESCE(SUM(oi.quantity), 0) AS total_quantity,
            COALESCE(SUM(oi.quantity * p.price), 0.0) AS total_revenue,
            COALESCE(AVG(oi.quantity * p.price), 0.0) AS average_order_value
        FROM order_items oi
        JOIN products p ON p.id = oi.product_id
        JOIN orders o ON o.id = oi.order_id
        WHERE o.created_at BETWEEN :start_date AND :end_date
    """
    
    params = {
        "start_date": start_date_naive,
        "end_date": end_date_naive
    }
    
    # Фильтры
    filters = []
    
    if request.category:
        filters.append("p.category::text = :category")
        params["category"] = request.category
    
    if request.product_id:
        filters.append("p.id = :product_id")
        params["product_id"] = request.product_id
    
    if filters:
        base_query += " AND " + " AND ".join(filters)
    
    # Выполняем запрос
    result = await db.execute(text(base_query), params)
    stats = result.first()
    
    return StatsResponse(
        total_quantity=stats.total_quantity,
        total_revenue=float(stats.total_revenue),
        average_order_value=float(stats.average_order_value)
    )

# Инициализация базы данных
@app.on_event("startup")
async def init_db():
    async with engine.begin() as conn:
        await conn.execute(text("DROP TYPE IF EXISTS status_enum"))
        await conn.run_sync(Base.metadata.create_all)

if __name__ == "__main__" and os.getenv("RUN_MAIN") != "true":
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)